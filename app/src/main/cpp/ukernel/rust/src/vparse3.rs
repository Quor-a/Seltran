//! 阶段 2 第十三步: SIMD/FP 前置组第三片 (3v/misc) 走 Rust。
//!
//! `asm_3v` (26 项 three-different 查表 + "2" 后缀 + 排列反推) 与
//! `asm_misc` (285 项 two-register misc 查表 + M_SHLL 回退 + M_CMP0
//! 向量比较 #0.0 形式) 的**决策**
//! 搬进 Rust, 表由脚本从 `src/uk_arm64_asm.c` 的两张 C 表确定性生成,
//! 与汇编/反汇编/解释器共用同一份官方定义。C 包装只剩 `emit32`。
//!
//! 三份无共享实现:
//!   - C:      `asm_3v_c` / `asm_misc_c` 真实发射
//!   - Rust:   `uk_rs_asm_vprefix3`
//!   - Python: `tools/rust_vprefix3_diff.py` 从 C 源独立解析两张表 + 决策模型

use std::ffi::{c_char, c_int, CStr};
use std::panic::catch_unwind;

use crate::instr::UkRsInstrOut;
use crate::vparse::{bad, hit, sf_parse_reg, strtok_comma};

#[derive(Clone, Copy)]
pub struct E3 { pub n: &'static str, pub opc: u32, pub u: u32, pub cat: i32, pub allow: u32 }
#[derive(Clone, Copy)]
pub struct EM {
    pub mn: &'static str, pub da: &'static str, pub sa: &'static str,
    pub g: u32, pub u: u32, pub size: u32, pub opc: u32, pub q: u32, pub cat: i32,
}

fn table3() -> &'static [E3] { &[
    E3 { n: "saddl", opc: 0, u: 0, cat: 0, allow: 7 },
    E3 { n: "uaddl", opc: 0, u: 1, cat: 0, allow: 7 },
    E3 { n: "saddw", opc: 1, u: 0, cat: 1, allow: 7 },
    E3 { n: "uaddw", opc: 1, u: 1, cat: 1, allow: 7 },
    E3 { n: "ssubl", opc: 2, u: 0, cat: 0, allow: 7 },
    E3 { n: "usubl", opc: 2, u: 1, cat: 0, allow: 7 },
    E3 { n: "ssubw", opc: 3, u: 0, cat: 1, allow: 7 },
    E3 { n: "usubw", opc: 3, u: 1, cat: 1, allow: 7 },
    E3 { n: "addhn", opc: 4, u: 0, cat: 2, allow: 7 },
    E3 { n: "raddhn", opc: 4, u: 1, cat: 2, allow: 7 },
    E3 { n: "sabal", opc: 5, u: 0, cat: 0, allow: 7 },
    E3 { n: "uabal", opc: 5, u: 1, cat: 0, allow: 7 },
    E3 { n: "subhn", opc: 6, u: 0, cat: 2, allow: 7 },
    E3 { n: "rsubhn", opc: 6, u: 1, cat: 2, allow: 7 },
    E3 { n: "sabdl", opc: 7, u: 0, cat: 0, allow: 7 },
    E3 { n: "uabdl", opc: 7, u: 1, cat: 0, allow: 7 },
    E3 { n: "smlal", opc: 8, u: 0, cat: 0, allow: 7 },
    E3 { n: "umlal", opc: 8, u: 1, cat: 0, allow: 7 },
    E3 { n: "sqdmlal", opc: 9, u: 0, cat: 0, allow: 6 },
    E3 { n: "smlsl", opc: 10, u: 0, cat: 0, allow: 7 },
    E3 { n: "umlsl", opc: 10, u: 1, cat: 0, allow: 7 },
    E3 { n: "sqdmlsl", opc: 11, u: 0, cat: 0, allow: 6 },
    E3 { n: "smull", opc: 12, u: 0, cat: 0, allow: 7 },
    E3 { n: "umull", opc: 12, u: 1, cat: 0, allow: 7 },
    E3 { n: "sqdmull", opc: 13, u: 0, cat: 0, allow: 6 },
    E3 { n: "pmull", opc: 14, u: 0, cat: 0, allow: 9 },
] }
fn misc_table() -> &'static [EM] { &[
    EM { mn: "rev64", da: "16b", sa: "16b", g: 0, u: 0, size: 0, opc: 1, q: 1, cat: 0 },
    EM { mn: "rev64", da: "8h", sa: "8h", g: 0, u: 0, size: 1, opc: 1, q: 1, cat: 0 },
    EM { mn: "rev64", da: "4s", sa: "4s", g: 0, u: 0, size: 2, opc: 1, q: 1, cat: 0 },
    EM { mn: "rev64", da: "8b", sa: "8b", g: 0, u: 0, size: 0, opc: 1, q: 0, cat: 0 },
    EM { mn: "rev64", da: "4h", sa: "4h", g: 0, u: 0, size: 1, opc: 1, q: 0, cat: 0 },
    EM { mn: "rev64", da: "2s", sa: "2s", g: 0, u: 0, size: 2, opc: 1, q: 0, cat: 0 },
    EM { mn: "rev32", da: "16b", sa: "16b", g: 0, u: 1, size: 0, opc: 1, q: 1, cat: 0 },
    EM { mn: "rev32", da: "8h", sa: "8h", g: 0, u: 1, size: 1, opc: 1, q: 1, cat: 0 },
    EM { mn: "rev32", da: "8b", sa: "8b", g: 0, u: 1, size: 0, opc: 1, q: 0, cat: 0 },
    EM { mn: "rev32", da: "4h", sa: "4h", g: 0, u: 1, size: 1, opc: 1, q: 0, cat: 0 },
    EM { mn: "rev16", da: "16b", sa: "16b", g: 0, u: 0, size: 0, opc: 3, q: 1, cat: 0 },
    EM { mn: "rev16", da: "8b", sa: "8b", g: 0, u: 0, size: 0, opc: 3, q: 0, cat: 0 },
    EM { mn: "saddlp", da: "8h", sa: "16b", g: 0, u: 0, size: 0, opc: 5, q: 1, cat: 1 },
    EM { mn: "saddlp", da: "4h", sa: "8b", g: 0, u: 0, size: 0, opc: 5, q: 0, cat: 1 },
    EM { mn: "saddlp", da: "4s", sa: "8h", g: 0, u: 0, size: 1, opc: 5, q: 1, cat: 1 },
    EM { mn: "saddlp", da: "2s", sa: "4h", g: 0, u: 0, size: 1, opc: 5, q: 0, cat: 1 },
    EM { mn: "saddlp", da: "2d", sa: "4s", g: 0, u: 0, size: 2, opc: 5, q: 1, cat: 1 },
    EM { mn: "saddlp", da: "1d", sa: "2s", g: 0, u: 0, size: 2, opc: 5, q: 0, cat: 1 },
    EM { mn: "uaddlp", da: "8h", sa: "16b", g: 0, u: 1, size: 0, opc: 5, q: 1, cat: 1 },
    EM { mn: "uaddlp", da: "4h", sa: "8b", g: 0, u: 1, size: 0, opc: 5, q: 0, cat: 1 },
    EM { mn: "uaddlp", da: "4s", sa: "8h", g: 0, u: 1, size: 1, opc: 5, q: 1, cat: 1 },
    EM { mn: "uaddlp", da: "2s", sa: "4h", g: 0, u: 1, size: 1, opc: 5, q: 0, cat: 1 },
    EM { mn: "uaddlp", da: "2d", sa: "4s", g: 0, u: 1, size: 2, opc: 5, q: 1, cat: 1 },
    EM { mn: "uaddlp", da: "1d", sa: "2s", g: 0, u: 1, size: 2, opc: 5, q: 0, cat: 1 },
    EM { mn: "sadalp", da: "8h", sa: "16b", g: 0, u: 0, size: 0, opc: 13, q: 1, cat: 1 },
    EM { mn: "sadalp", da: "4h", sa: "8b", g: 0, u: 0, size: 0, opc: 13, q: 0, cat: 1 },
    EM { mn: "sadalp", da: "4s", sa: "8h", g: 0, u: 0, size: 1, opc: 13, q: 1, cat: 1 },
    EM { mn: "sadalp", da: "2s", sa: "4h", g: 0, u: 0, size: 1, opc: 13, q: 0, cat: 1 },
    EM { mn: "sadalp", da: "2d", sa: "4s", g: 0, u: 0, size: 2, opc: 13, q: 1, cat: 1 },
    EM { mn: "sadalp", da: "1d", sa: "2s", g: 0, u: 0, size: 2, opc: 13, q: 0, cat: 1 },
    EM { mn: "uadalp", da: "8h", sa: "16b", g: 0, u: 1, size: 0, opc: 13, q: 1, cat: 1 },
    EM { mn: "uadalp", da: "4h", sa: "8b", g: 0, u: 1, size: 0, opc: 13, q: 0, cat: 1 },
    EM { mn: "uadalp", da: "4s", sa: "8h", g: 0, u: 1, size: 1, opc: 13, q: 1, cat: 1 },
    EM { mn: "uadalp", da: "2s", sa: "4h", g: 0, u: 1, size: 1, opc: 13, q: 0, cat: 1 },
    EM { mn: "uadalp", da: "2d", sa: "4s", g: 0, u: 1, size: 2, opc: 13, q: 1, cat: 1 },
    EM { mn: "uadalp", da: "1d", sa: "2s", g: 0, u: 1, size: 2, opc: 13, q: 0, cat: 1 },
    EM { mn: "suqadd", da: "16b", sa: "16b", g: 0, u: 0, size: 0, opc: 7, q: 1, cat: 2 },
    EM { mn: "suqadd", da: "8h", sa: "8h", g: 0, u: 0, size: 1, opc: 7, q: 1, cat: 2 },
    EM { mn: "suqadd", da: "4s", sa: "4s", g: 0, u: 0, size: 2, opc: 7, q: 1, cat: 2 },
    EM { mn: "suqadd", da: "2d", sa: "2d", g: 0, u: 0, size: 3, opc: 7, q: 1, cat: 2 },
    EM { mn: "suqadd", da: "8b", sa: "8b", g: 0, u: 0, size: 0, opc: 7, q: 0, cat: 2 },
    EM { mn: "suqadd", da: "4h", sa: "4h", g: 0, u: 0, size: 1, opc: 7, q: 0, cat: 2 },
    EM { mn: "suqadd", da: "2s", sa: "2s", g: 0, u: 0, size: 2, opc: 7, q: 0, cat: 2 },
    EM { mn: "usqadd", da: "16b", sa: "16b", g: 0, u: 1, size: 0, opc: 7, q: 1, cat: 2 },
    EM { mn: "usqadd", da: "8h", sa: "8h", g: 0, u: 1, size: 1, opc: 7, q: 1, cat: 2 },
    EM { mn: "usqadd", da: "4s", sa: "4s", g: 0, u: 1, size: 2, opc: 7, q: 1, cat: 2 },
    EM { mn: "usqadd", da: "2d", sa: "2d", g: 0, u: 1, size: 3, opc: 7, q: 1, cat: 2 },
    EM { mn: "usqadd", da: "8b", sa: "8b", g: 0, u: 1, size: 0, opc: 7, q: 0, cat: 2 },
    EM { mn: "usqadd", da: "4h", sa: "4h", g: 0, u: 1, size: 1, opc: 7, q: 0, cat: 2 },
    EM { mn: "usqadd", da: "2s", sa: "2s", g: 0, u: 1, size: 2, opc: 7, q: 0, cat: 2 },
    EM { mn: "sqabs", da: "16b", sa: "16b", g: 0, u: 0, size: 0, opc: 15, q: 1, cat: 3 },
    EM { mn: "sqabs", da: "8h", sa: "8h", g: 0, u: 0, size: 1, opc: 15, q: 1, cat: 3 },
    EM { mn: "sqabs", da: "4s", sa: "4s", g: 0, u: 0, size: 2, opc: 15, q: 1, cat: 3 },
    EM { mn: "sqabs", da: "2d", sa: "2d", g: 0, u: 0, size: 3, opc: 15, q: 1, cat: 3 },
    EM { mn: "sqabs", da: "8b", sa: "8b", g: 0, u: 0, size: 0, opc: 15, q: 0, cat: 3 },
    EM { mn: "sqabs", da: "4h", sa: "4h", g: 0, u: 0, size: 1, opc: 15, q: 0, cat: 3 },
    EM { mn: "sqabs", da: "2s", sa: "2s", g: 0, u: 0, size: 2, opc: 15, q: 0, cat: 3 },
    EM { mn: "sqneg", da: "16b", sa: "16b", g: 0, u: 1, size: 0, opc: 15, q: 1, cat: 3 },
    EM { mn: "sqneg", da: "8h", sa: "8h", g: 0, u: 1, size: 1, opc: 15, q: 1, cat: 3 },
    EM { mn: "sqneg", da: "4s", sa: "4s", g: 0, u: 1, size: 2, opc: 15, q: 1, cat: 3 },
    EM { mn: "sqneg", da: "2d", sa: "2d", g: 0, u: 1, size: 3, opc: 15, q: 1, cat: 3 },
    EM { mn: "sqneg", da: "8b", sa: "8b", g: 0, u: 1, size: 0, opc: 15, q: 0, cat: 3 },
    EM { mn: "sqneg", da: "4h", sa: "4h", g: 0, u: 1, size: 1, opc: 15, q: 0, cat: 3 },
    EM { mn: "sqneg", da: "2s", sa: "2s", g: 0, u: 1, size: 2, opc: 15, q: 0, cat: 3 },
    EM { mn: "abs", da: "16b", sa: "16b", g: 0, u: 0, size: 0, opc: 23, q: 1, cat: 3 },
    EM { mn: "abs", da: "8h", sa: "8h", g: 0, u: 0, size: 1, opc: 23, q: 1, cat: 3 },
    EM { mn: "abs", da: "4s", sa: "4s", g: 0, u: 0, size: 2, opc: 23, q: 1, cat: 3 },
    EM { mn: "abs", da: "2d", sa: "2d", g: 0, u: 0, size: 3, opc: 23, q: 1, cat: 3 },
    EM { mn: "abs", da: "8b", sa: "8b", g: 0, u: 0, size: 0, opc: 23, q: 0, cat: 3 },
    EM { mn: "abs", da: "4h", sa: "4h", g: 0, u: 0, size: 1, opc: 23, q: 0, cat: 3 },
    EM { mn: "abs", da: "2s", sa: "2s", g: 0, u: 0, size: 2, opc: 23, q: 0, cat: 3 },
    EM { mn: "neg", da: "16b", sa: "16b", g: 0, u: 1, size: 0, opc: 23, q: 1, cat: 3 },
    EM { mn: "neg", da: "8h", sa: "8h", g: 0, u: 1, size: 1, opc: 23, q: 1, cat: 3 },
    EM { mn: "neg", da: "4s", sa: "4s", g: 0, u: 1, size: 2, opc: 23, q: 1, cat: 3 },
    EM { mn: "neg", da: "2d", sa: "2d", g: 0, u: 1, size: 3, opc: 23, q: 1, cat: 3 },
    EM { mn: "neg", da: "8b", sa: "8b", g: 0, u: 1, size: 0, opc: 23, q: 0, cat: 3 },
    EM { mn: "neg", da: "4h", sa: "4h", g: 0, u: 1, size: 1, opc: 23, q: 0, cat: 3 },
    EM { mn: "neg", da: "2s", sa: "2s", g: 0, u: 1, size: 2, opc: 23, q: 0, cat: 3 },
    EM { mn: "cls", da: "16b", sa: "16b", g: 0, u: 0, size: 0, opc: 9, q: 1, cat: 3 },
    EM { mn: "cls", da: "8h", sa: "8h", g: 0, u: 0, size: 1, opc: 9, q: 1, cat: 3 },
    EM { mn: "cls", da: "4s", sa: "4s", g: 0, u: 0, size: 2, opc: 9, q: 1, cat: 3 },
    EM { mn: "cls", da: "8b", sa: "8b", g: 0, u: 0, size: 0, opc: 9, q: 0, cat: 3 },
    EM { mn: "cls", da: "4h", sa: "4h", g: 0, u: 0, size: 1, opc: 9, q: 0, cat: 3 },
    EM { mn: "cls", da: "2s", sa: "2s", g: 0, u: 0, size: 2, opc: 9, q: 0, cat: 3 },
    EM { mn: "clz", da: "16b", sa: "16b", g: 0, u: 1, size: 0, opc: 9, q: 1, cat: 3 },
    EM { mn: "clz", da: "8h", sa: "8h", g: 0, u: 1, size: 1, opc: 9, q: 1, cat: 3 },
    EM { mn: "clz", da: "4s", sa: "4s", g: 0, u: 1, size: 2, opc: 9, q: 1, cat: 3 },
    EM { mn: "clz", da: "8b", sa: "8b", g: 0, u: 1, size: 0, opc: 9, q: 0, cat: 3 },
    EM { mn: "clz", da: "4h", sa: "4h", g: 0, u: 1, size: 1, opc: 9, q: 0, cat: 3 },
    EM { mn: "clz", da: "2s", sa: "2s", g: 0, u: 1, size: 2, opc: 9, q: 0, cat: 3 },
    EM { mn: "cnt", da: "16b", sa: "16b", g: 0, u: 0, size: 0, opc: 11, q: 1, cat: 3 },
    EM { mn: "cnt", da: "8b", sa: "8b", g: 0, u: 0, size: 0, opc: 11, q: 0, cat: 3 },
    EM { mn: "mvn", da: "16b", sa: "16b", g: 0, u: 1, size: 0, opc: 11, q: 1, cat: 3 },
    EM { mn: "mvn", da: "8b", sa: "8b", g: 0, u: 1, size: 0, opc: 11, q: 0, cat: 3 },
    EM { mn: "rbit", da: "16b", sa: "16b", g: 0, u: 1, size: 1, opc: 11, q: 1, cat: 3 },
    EM { mn: "rbit", da: "8b", sa: "8b", g: 0, u: 1, size: 1, opc: 11, q: 0, cat: 3 },
    EM { mn: "cmgt", da: "8b", sa: "8b", g: 0, u: 0, size: 0, opc: 17, q: 0, cat: 14 }, // FIX63
    EM { mn: "cmgt", da: "16b", sa: "16b", g: 0, u: 0, size: 0, opc: 17, q: 1, cat: 14 }, // FIX63
    EM { mn: "cmgt", da: "4h", sa: "4h", g: 0, u: 0, size: 1, opc: 17, q: 0, cat: 14 }, // FIX63
    EM { mn: "cmgt", da: "8h", sa: "8h", g: 0, u: 0, size: 1, opc: 17, q: 1, cat: 14 }, // FIX63
    EM { mn: "cmgt", da: "2s", sa: "2s", g: 0, u: 0, size: 2, opc: 17, q: 0, cat: 14 }, // FIX63
    EM { mn: "cmgt", da: "4s", sa: "4s", g: 0, u: 0, size: 2, opc: 17, q: 1, cat: 14 }, // FIX63
    EM { mn: "cmgt", da: "2d", sa: "2d", g: 0, u: 0, size: 3, opc: 17, q: 1, cat: 14 }, // FIX63
    EM { mn: "cmge", da: "8b", sa: "8b", g: 0, u: 1, size: 0, opc: 17, q: 0, cat: 14 }, // FIX63
    EM { mn: "cmge", da: "16b", sa: "16b", g: 0, u: 1, size: 0, opc: 17, q: 1, cat: 14 }, // FIX63
    EM { mn: "cmge", da: "4h", sa: "4h", g: 0, u: 1, size: 1, opc: 17, q: 0, cat: 14 }, // FIX63
    EM { mn: "cmge", da: "8h", sa: "8h", g: 0, u: 1, size: 1, opc: 17, q: 1, cat: 14 }, // FIX63
    EM { mn: "cmge", da: "2s", sa: "2s", g: 0, u: 1, size: 2, opc: 17, q: 0, cat: 14 }, // FIX63
    EM { mn: "cmge", da: "4s", sa: "4s", g: 0, u: 1, size: 2, opc: 17, q: 1, cat: 14 }, // FIX63
    EM { mn: "cmge", da: "2d", sa: "2d", g: 0, u: 1, size: 3, opc: 17, q: 1, cat: 14 }, // FIX63
    EM { mn: "cmeq", da: "8b", sa: "8b", g: 0, u: 0, size: 0, opc: 19, q: 0, cat: 14 }, // FIX63
    EM { mn: "cmeq", da: "16b", sa: "16b", g: 0, u: 0, size: 0, opc: 19, q: 1, cat: 14 }, // FIX63
    EM { mn: "cmeq", da: "4h", sa: "4h", g: 0, u: 0, size: 1, opc: 19, q: 0, cat: 14 }, // FIX63
    EM { mn: "cmeq", da: "8h", sa: "8h", g: 0, u: 0, size: 1, opc: 19, q: 1, cat: 14 }, // FIX63
    EM { mn: "cmeq", da: "2s", sa: "2s", g: 0, u: 0, size: 2, opc: 19, q: 0, cat: 14 }, // FIX63
    EM { mn: "cmeq", da: "4s", sa: "4s", g: 0, u: 0, size: 2, opc: 19, q: 1, cat: 14 }, // FIX63
    EM { mn: "cmeq", da: "2d", sa: "2d", g: 0, u: 0, size: 3, opc: 19, q: 1, cat: 14 }, // FIX63
    EM { mn: "cmle", da: "8b", sa: "8b", g: 0, u: 1, size: 0, opc: 19, q: 0, cat: 14 }, // FIX63
    EM { mn: "cmle", da: "16b", sa: "16b", g: 0, u: 1, size: 0, opc: 19, q: 1, cat: 14 }, // FIX63
    EM { mn: "cmle", da: "4h", sa: "4h", g: 0, u: 1, size: 1, opc: 19, q: 0, cat: 14 }, // FIX63
    EM { mn: "cmle", da: "8h", sa: "8h", g: 0, u: 1, size: 1, opc: 19, q: 1, cat: 14 }, // FIX63
    EM { mn: "cmle", da: "2s", sa: "2s", g: 0, u: 1, size: 2, opc: 19, q: 0, cat: 14 }, // FIX63
    EM { mn: "cmle", da: "4s", sa: "4s", g: 0, u: 1, size: 2, opc: 19, q: 1, cat: 14 }, // FIX63
    EM { mn: "cmle", da: "2d", sa: "2d", g: 0, u: 1, size: 3, opc: 19, q: 1, cat: 14 }, // FIX63
    EM { mn: "cmlt", da: "8b", sa: "8b", g: 0, u: 0, size: 0, opc: 21, q: 0, cat: 14 }, // FIX63
    EM { mn: "cmlt", da: "16b", sa: "16b", g: 0, u: 0, size: 0, opc: 21, q: 1, cat: 14 }, // FIX63
    EM { mn: "cmlt", da: "4h", sa: "4h", g: 0, u: 0, size: 1, opc: 21, q: 0, cat: 14 }, // FIX63
    EM { mn: "cmlt", da: "8h", sa: "8h", g: 0, u: 0, size: 1, opc: 21, q: 1, cat: 14 }, // FIX63
    EM { mn: "cmlt", da: "2s", sa: "2s", g: 0, u: 0, size: 2, opc: 21, q: 0, cat: 14 }, // FIX63
    EM { mn: "cmlt", da: "4s", sa: "4s", g: 0, u: 0, size: 2, opc: 21, q: 1, cat: 14 }, // FIX63
    EM { mn: "cmlt", da: "2d", sa: "2d", g: 0, u: 0, size: 3, opc: 21, q: 1, cat: 14 }, // FIX63
    EM { mn: "fcmgt", da: "2s", sa: "2s", g: 0, u: 0, size: 2, opc: 25, q: 0, cat: 13 },
    EM { mn: "fcmgt", da: "4s", sa: "4s", g: 0, u: 0, size: 2, opc: 25, q: 1, cat: 13 },
    EM { mn: "fcmgt", da: "2d", sa: "2d", g: 0, u: 0, size: 3, opc: 25, q: 1, cat: 13 },
    EM { mn: "fcmgt", da: "4h", sa: "4h", g: 24, u: 0, size: 3, opc: 25, q: 0, cat: 13 },
    EM { mn: "fcmgt", da: "8h", sa: "8h", g: 24, u: 0, size: 3, opc: 25, q: 1, cat: 13 },
    EM { mn: "fcmge", da: "2s", sa: "2s", g: 0, u: 1, size: 2, opc: 25, q: 0, cat: 13 },
    EM { mn: "fcmge", da: "4s", sa: "4s", g: 0, u: 1, size: 2, opc: 25, q: 1, cat: 13 },
    EM { mn: "fcmge", da: "2d", sa: "2d", g: 0, u: 1, size: 3, opc: 25, q: 1, cat: 13 },
    EM { mn: "fcmge", da: "4h", sa: "4h", g: 24, u: 1, size: 3, opc: 25, q: 0, cat: 13 },
    EM { mn: "fcmge", da: "8h", sa: "8h", g: 24, u: 1, size: 3, opc: 25, q: 1, cat: 13 },
    EM { mn: "fcmeq", da: "2s", sa: "2s", g: 0, u: 0, size: 2, opc: 27, q: 0, cat: 13 },
    EM { mn: "fcmeq", da: "4s", sa: "4s", g: 0, u: 0, size: 2, opc: 27, q: 1, cat: 13 },
    EM { mn: "fcmeq", da: "2d", sa: "2d", g: 0, u: 0, size: 3, opc: 27, q: 1, cat: 13 },
    EM { mn: "fcmeq", da: "4h", sa: "4h", g: 24, u: 0, size: 3, opc: 27, q: 0, cat: 13 },
    EM { mn: "fcmeq", da: "8h", sa: "8h", g: 24, u: 0, size: 3, opc: 27, q: 1, cat: 13 },
    EM { mn: "fcmle", da: "2s", sa: "2s", g: 0, u: 1, size: 2, opc: 27, q: 0, cat: 13 },
    EM { mn: "fcmle", da: "4s", sa: "4s", g: 0, u: 1, size: 2, opc: 27, q: 1, cat: 13 },
    EM { mn: "fcmle", da: "2d", sa: "2d", g: 0, u: 1, size: 3, opc: 27, q: 1, cat: 13 },
    EM { mn: "fcmle", da: "4h", sa: "4h", g: 24, u: 1, size: 3, opc: 27, q: 0, cat: 13 },
    EM { mn: "fcmle", da: "8h", sa: "8h", g: 24, u: 1, size: 3, opc: 27, q: 1, cat: 13 },
    EM { mn: "fcmlt", da: "2s", sa: "2s", g: 0, u: 0, size: 2, opc: 29, q: 0, cat: 13 },
    EM { mn: "fcmlt", da: "4s", sa: "4s", g: 0, u: 0, size: 2, opc: 29, q: 1, cat: 13 },
    EM { mn: "fcmlt", da: "2d", sa: "2d", g: 0, u: 0, size: 3, opc: 29, q: 1, cat: 13 },
    EM { mn: "fcmlt", da: "4h", sa: "4h", g: 24, u: 0, size: 3, opc: 29, q: 0, cat: 13 },
    EM { mn: "fcmlt", da: "8h", sa: "8h", g: 24, u: 0, size: 3, opc: 29, q: 1, cat: 13 },
    EM { mn: "fabs", da: "4h", sa: "4h", g: 24, u: 0, size: 3, opc: 31, q: 0, cat: 11 },
    EM { mn: "fabs", da: "8h", sa: "8h", g: 24, u: 0, size: 3, opc: 31, q: 1, cat: 11 },
    EM { mn: "fabs", da: "4s", sa: "4s", g: 0, u: 0, size: 2, opc: 31, q: 1, cat: 11 },
    EM { mn: "fabs", da: "2d", sa: "2d", g: 0, u: 0, size: 3, opc: 31, q: 1, cat: 11 },
    EM { mn: "fabs", da: "2s", sa: "2s", g: 0, u: 0, size: 2, opc: 31, q: 0, cat: 11 },
    EM { mn: "fneg", da: "4h", sa: "4h", g: 24, u: 1, size: 3, opc: 31, q: 0, cat: 11 },
    EM { mn: "fneg", da: "8h", sa: "8h", g: 24, u: 1, size: 3, opc: 31, q: 1, cat: 11 },
    EM { mn: "fneg", da: "4s", sa: "4s", g: 0, u: 1, size: 2, opc: 31, q: 1, cat: 11 },
    EM { mn: "fneg", da: "2d", sa: "2d", g: 0, u: 1, size: 3, opc: 31, q: 1, cat: 11 },
    EM { mn: "fneg", da: "2s", sa: "2s", g: 0, u: 1, size: 2, opc: 31, q: 0, cat: 11 },
    EM { mn: "xtn2", da: "16b", sa: "8h", g: 1, u: 0, size: 0, opc: 5, q: 1, cat: 9 },
    EM { mn: "xtn2", da: "8h", sa: "4s", g: 1, u: 0, size: 1, opc: 5, q: 1, cat: 9 },
    EM { mn: "xtn2", da: "4s", sa: "2d", g: 1, u: 0, size: 2, opc: 5, q: 1, cat: 9 },
    EM { mn: "xtn", da: "8b", sa: "8h", g: 1, u: 0, size: 0, opc: 5, q: 0, cat: 9 },
    EM { mn: "xtn", da: "4h", sa: "4s", g: 1, u: 0, size: 1, opc: 5, q: 0, cat: 9 },
    EM { mn: "xtn", da: "2s", sa: "2d", g: 1, u: 0, size: 2, opc: 5, q: 0, cat: 9 },
    EM { mn: "sqxtun2", da: "16b", sa: "8h", g: 1, u: 1, size: 0, opc: 5, q: 1, cat: 10 },
    EM { mn: "sqxtun2", da: "8h", sa: "4s", g: 1, u: 1, size: 1, opc: 5, q: 1, cat: 10 },
    EM { mn: "sqxtun2", da: "4s", sa: "2d", g: 1, u: 1, size: 2, opc: 5, q: 1, cat: 10 },
    EM { mn: "sqxtun", da: "8b", sa: "8h", g: 1, u: 1, size: 0, opc: 5, q: 0, cat: 10 },
    EM { mn: "sqxtun", da: "4h", sa: "4s", g: 1, u: 1, size: 1, opc: 5, q: 0, cat: 10 },
    EM { mn: "sqxtun", da: "2s", sa: "2d", g: 1, u: 1, size: 2, opc: 5, q: 0, cat: 10 },
    EM { mn: "sqxtn2", da: "16b", sa: "8h", g: 1, u: 0, size: 0, opc: 9, q: 1, cat: 10 },
    EM { mn: "sqxtn2", da: "8h", sa: "4s", g: 1, u: 0, size: 1, opc: 9, q: 1, cat: 10 },
    EM { mn: "sqxtn2", da: "4s", sa: "2d", g: 1, u: 0, size: 2, opc: 9, q: 1, cat: 10 },
    EM { mn: "sqxtn", da: "8b", sa: "8h", g: 1, u: 0, size: 0, opc: 9, q: 0, cat: 10 },
    EM { mn: "sqxtn", da: "4h", sa: "4s", g: 1, u: 0, size: 1, opc: 9, q: 0, cat: 10 },
    EM { mn: "sqxtn", da: "2s", sa: "2d", g: 1, u: 0, size: 2, opc: 9, q: 0, cat: 10 },
    EM { mn: "uqxtn2", da: "16b", sa: "8h", g: 1, u: 1, size: 0, opc: 9, q: 1, cat: 10 },
    EM { mn: "uqxtn2", da: "8h", sa: "4s", g: 1, u: 1, size: 1, opc: 9, q: 1, cat: 10 },
    EM { mn: "uqxtn2", da: "4s", sa: "2d", g: 1, u: 1, size: 2, opc: 9, q: 1, cat: 10 },
    EM { mn: "uqxtn", da: "8b", sa: "8h", g: 1, u: 1, size: 0, opc: 9, q: 0, cat: 10 },
    EM { mn: "uqxtn", da: "4h", sa: "4s", g: 1, u: 1, size: 1, opc: 9, q: 0, cat: 10 },
    EM { mn: "uqxtn", da: "2s", sa: "2d", g: 1, u: 1, size: 2, opc: 9, q: 0, cat: 10 },
    EM { mn: "shll2", da: "8h", sa: "16b", g: 1, u: 1, size: 0, opc: 7, q: 1, cat: 12 },
    EM { mn: "shll2", da: "4s", sa: "8h", g: 1, u: 1, size: 1, opc: 7, q: 1, cat: 12 },
    EM { mn: "shll2", da: "2d", sa: "4s", g: 1, u: 1, size: 2, opc: 7, q: 1, cat: 12 },
    EM { mn: "shll", da: "8h", sa: "8b", g: 1, u: 1, size: 0, opc: 7, q: 0, cat: 12 },
    EM { mn: "shll", da: "4s", sa: "4h", g: 1, u: 1, size: 1, opc: 7, q: 0, cat: 12 },
    EM { mn: "shll", da: "2d", sa: "2s", g: 1, u: 1, size: 2, opc: 7, q: 0, cat: 12 },
    EM { mn: "fcvtn2", da: "8h", sa: "4s", g: 1, u: 0, size: 0, opc: 13, q: 1, cat: 7 },
    EM { mn: "fcvtn2", da: "4s", sa: "2d", g: 1, u: 0, size: 1, opc: 13, q: 1, cat: 7 },
    EM { mn: "fcvtn", da: "4h", sa: "4s", g: 1, u: 0, size: 0, opc: 13, q: 0, cat: 7 },
    EM { mn: "fcvtn", da: "2s", sa: "2d", g: 1, u: 0, size: 1, opc: 13, q: 0, cat: 7 },
    EM { mn: "fcvtxn2", da: "4s", sa: "2d", g: 1, u: 1, size: 1, opc: 13, q: 1, cat: 7 },
    EM { mn: "fcvtxn", da: "2s", sa: "2d", g: 1, u: 1, size: 1, opc: 13, q: 0, cat: 7 },
    EM { mn: "fcvtl", da: "4s", sa: "4h", g: 1, u: 0, size: 0, opc: 15, q: 0, cat: 8 },
    EM { mn: "fcvtl", da: "2d", sa: "2s", g: 1, u: 0, size: 1, opc: 15, q: 0, cat: 8 },
    EM { mn: "fcvtl2", da: "4s", sa: "8h", g: 1, u: 0, size: 0, opc: 15, q: 1, cat: 8 },
    EM { mn: "fcvtl2", da: "2d", sa: "4s", g: 1, u: 0, size: 1, opc: 15, q: 1, cat: 8 },
    EM { mn: "frintn", da: "4h", sa: "4h", g: 25, u: 0, size: 1, opc: 17, q: 0, cat: 4 },
    EM { mn: "frintn", da: "8h", sa: "8h", g: 25, u: 0, size: 1, opc: 17, q: 1, cat: 4 },
    EM { mn: "frintn", da: "4s", sa: "4s", g: 1, u: 0, size: 0, opc: 17, q: 1, cat: 4 },
    EM { mn: "frintn", da: "2d", sa: "2d", g: 1, u: 0, size: 1, opc: 17, q: 1, cat: 4 },
    EM { mn: "frintn", da: "2s", sa: "2s", g: 1, u: 0, size: 0, opc: 17, q: 0, cat: 4 },
    EM { mn: "frinta", da: "4h", sa: "4h", g: 25, u: 1, size: 1, opc: 17, q: 0, cat: 4 },
    EM { mn: "frinta", da: "8h", sa: "8h", g: 25, u: 1, size: 1, opc: 17, q: 1, cat: 4 },
    EM { mn: "frinta", da: "4s", sa: "4s", g: 1, u: 1, size: 0, opc: 17, q: 1, cat: 4 },
    EM { mn: "frinta", da: "2d", sa: "2d", g: 1, u: 1, size: 1, opc: 17, q: 1, cat: 4 },
    EM { mn: "frinta", da: "2s", sa: "2s", g: 1, u: 1, size: 0, opc: 17, q: 0, cat: 4 },
    EM { mn: "frintp", da: "4h", sa: "4h", g: 25, u: 0, size: 3, opc: 17, q: 0, cat: 4 },
    EM { mn: "frintp", da: "8h", sa: "8h", g: 25, u: 0, size: 3, opc: 17, q: 1, cat: 4 },
    EM { mn: "frintp", da: "4s", sa: "4s", g: 1, u: 0, size: 2, opc: 17, q: 1, cat: 4 },
    EM { mn: "frintp", da: "2d", sa: "2d", g: 1, u: 0, size: 3, opc: 17, q: 1, cat: 4 },
    EM { mn: "frintp", da: "2s", sa: "2s", g: 1, u: 0, size: 2, opc: 17, q: 0, cat: 4 },
    EM { mn: "frintm", da: "4h", sa: "4h", g: 25, u: 0, size: 1, opc: 19, q: 0, cat: 4 },
    EM { mn: "frintm", da: "8h", sa: "8h", g: 25, u: 0, size: 1, opc: 19, q: 1, cat: 4 },
    EM { mn: "frintm", da: "4s", sa: "4s", g: 1, u: 0, size: 0, opc: 19, q: 1, cat: 4 },
    EM { mn: "frintm", da: "2d", sa: "2d", g: 1, u: 0, size: 1, opc: 19, q: 1, cat: 4 },
    EM { mn: "frintm", da: "2s", sa: "2s", g: 1, u: 0, size: 0, opc: 19, q: 0, cat: 4 },
    EM { mn: "frintx", da: "4h", sa: "4h", g: 25, u: 1, size: 1, opc: 19, q: 0, cat: 4 },
    EM { mn: "frintx", da: "8h", sa: "8h", g: 25, u: 1, size: 1, opc: 19, q: 1, cat: 4 },
    EM { mn: "frintx", da: "4s", sa: "4s", g: 1, u: 1, size: 0, opc: 19, q: 1, cat: 4 },
    EM { mn: "frintx", da: "2d", sa: "2d", g: 1, u: 1, size: 1, opc: 19, q: 1, cat: 4 },
    EM { mn: "frintx", da: "2s", sa: "2s", g: 1, u: 1, size: 0, opc: 19, q: 0, cat: 4 },
    EM { mn: "frintz", da: "4h", sa: "4h", g: 25, u: 0, size: 3, opc: 19, q: 0, cat: 4 },
    EM { mn: "frintz", da: "8h", sa: "8h", g: 25, u: 0, size: 3, opc: 19, q: 1, cat: 4 },
    EM { mn: "frintz", da: "4s", sa: "4s", g: 1, u: 0, size: 2, opc: 19, q: 1, cat: 4 },
    EM { mn: "frintz", da: "2d", sa: "2d", g: 1, u: 0, size: 3, opc: 19, q: 1, cat: 4 },
    EM { mn: "frintz", da: "2s", sa: "2s", g: 1, u: 0, size: 2, opc: 19, q: 0, cat: 4 },
    EM { mn: "frinti", da: "4h", sa: "4h", g: 25, u: 1, size: 3, opc: 19, q: 0, cat: 4 },
    EM { mn: "frinti", da: "8h", sa: "8h", g: 25, u: 1, size: 3, opc: 19, q: 1, cat: 4 },
    EM { mn: "frinti", da: "4s", sa: "4s", g: 1, u: 1, size: 2, opc: 19, q: 1, cat: 4 },
    EM { mn: "frinti", da: "2d", sa: "2d", g: 1, u: 1, size: 3, opc: 19, q: 1, cat: 4 },
    EM { mn: "frinti", da: "2s", sa: "2s", g: 1, u: 1, size: 2, opc: 19, q: 0, cat: 4 },
    EM { mn: "fcvtns", da: "4h", sa: "4h", g: 25, u: 0, size: 1, opc: 21, q: 0, cat: 5 },
    EM { mn: "fcvtns", da: "8h", sa: "8h", g: 25, u: 0, size: 1, opc: 21, q: 1, cat: 5 },
    EM { mn: "fcvtns", da: "4s", sa: "4s", g: 1, u: 0, size: 0, opc: 21, q: 1, cat: 5 },
    EM { mn: "fcvtns", da: "2d", sa: "2d", g: 1, u: 0, size: 1, opc: 21, q: 1, cat: 5 },
    EM { mn: "fcvtns", da: "2s", sa: "2s", g: 1, u: 0, size: 0, opc: 21, q: 0, cat: 5 },
    EM { mn: "fcvtnu", da: "4h", sa: "4h", g: 25, u: 1, size: 1, opc: 21, q: 0, cat: 5 },
    EM { mn: "fcvtnu", da: "8h", sa: "8h", g: 25, u: 1, size: 1, opc: 21, q: 1, cat: 5 },
    EM { mn: "fcvtnu", da: "4s", sa: "4s", g: 1, u: 1, size: 0, opc: 21, q: 1, cat: 5 },
    EM { mn: "fcvtnu", da: "2d", sa: "2d", g: 1, u: 1, size: 1, opc: 21, q: 1, cat: 5 },
    EM { mn: "fcvtnu", da: "2s", sa: "2s", g: 1, u: 1, size: 0, opc: 21, q: 0, cat: 5 },
    EM { mn: "fcvtps", da: "4h", sa: "4h", g: 25, u: 0, size: 3, opc: 21, q: 0, cat: 5 },
    EM { mn: "fcvtps", da: "8h", sa: "8h", g: 25, u: 0, size: 3, opc: 21, q: 1, cat: 5 },
    EM { mn: "fcvtps", da: "4s", sa: "4s", g: 1, u: 0, size: 2, opc: 21, q: 1, cat: 5 },
    EM { mn: "fcvtps", da: "2d", sa: "2d", g: 1, u: 0, size: 3, opc: 21, q: 1, cat: 5 },
    EM { mn: "fcvtps", da: "2s", sa: "2s", g: 1, u: 0, size: 2, opc: 21, q: 0, cat: 5 },
    EM { mn: "fcvtpu", da: "4h", sa: "4h", g: 25, u: 1, size: 3, opc: 21, q: 0, cat: 5 },
    EM { mn: "fcvtpu", da: "8h", sa: "8h", g: 25, u: 1, size: 3, opc: 21, q: 1, cat: 5 },
    EM { mn: "fcvtpu", da: "4s", sa: "4s", g: 1, u: 1, size: 2, opc: 21, q: 1, cat: 5 },
    EM { mn: "fcvtpu", da: "2d", sa: "2d", g: 1, u: 1, size: 3, opc: 21, q: 1, cat: 5 },
    EM { mn: "fcvtpu", da: "2s", sa: "2s", g: 1, u: 1, size: 2, opc: 21, q: 0, cat: 5 },
    EM { mn: "fcvtms", da: "4h", sa: "4h", g: 25, u: 0, size: 1, opc: 23, q: 0, cat: 5 },
    EM { mn: "fcvtms", da: "8h", sa: "8h", g: 25, u: 0, size: 1, opc: 23, q: 1, cat: 5 },
    EM { mn: "fcvtms", da: "4s", sa: "4s", g: 1, u: 0, size: 0, opc: 23, q: 1, cat: 5 },
    EM { mn: "fcvtms", da: "2d", sa: "2d", g: 1, u: 0, size: 1, opc: 23, q: 1, cat: 5 },
    EM { mn: "fcvtms", da: "2s", sa: "2s", g: 1, u: 0, size: 0, opc: 23, q: 0, cat: 5 },
    EM { mn: "fcvtmu", da: "4h", sa: "4h", g: 25, u: 1, size: 1, opc: 23, q: 0, cat: 5 },
    EM { mn: "fcvtmu", da: "8h", sa: "8h", g: 25, u: 1, size: 1, opc: 23, q: 1, cat: 5 },
    EM { mn: "fcvtmu", da: "4s", sa: "4s", g: 1, u: 1, size: 0, opc: 23, q: 1, cat: 5 },
    EM { mn: "fcvtmu", da: "2d", sa: "2d", g: 1, u: 1, size: 1, opc: 23, q: 1, cat: 5 },
    EM { mn: "fcvtmu", da: "2s", sa: "2s", g: 1, u: 1, size: 0, opc: 23, q: 0, cat: 5 },
    EM { mn: "fcvtzs", da: "4h", sa: "4h", g: 25, u: 0, size: 3, opc: 23, q: 0, cat: 5 },
    EM { mn: "fcvtzs", da: "8h", sa: "8h", g: 25, u: 0, size: 3, opc: 23, q: 1, cat: 5 },
    EM { mn: "fcvtzs", da: "4s", sa: "4s", g: 1, u: 0, size: 2, opc: 23, q: 1, cat: 5 },
    EM { mn: "fcvtzs", da: "2d", sa: "2d", g: 1, u: 0, size: 3, opc: 23, q: 1, cat: 5 },
    EM { mn: "fcvtzs", da: "2s", sa: "2s", g: 1, u: 0, size: 2, opc: 23, q: 0, cat: 5 },
    EM { mn: "fcvtzu", da: "4h", sa: "4h", g: 25, u: 1, size: 3, opc: 23, q: 0, cat: 5 },
    EM { mn: "fcvtzu", da: "8h", sa: "8h", g: 25, u: 1, size: 3, opc: 23, q: 1, cat: 5 },
    EM { mn: "fcvtzu", da: "4s", sa: "4s", g: 1, u: 1, size: 2, opc: 23, q: 1, cat: 5 },
    EM { mn: "fcvtzu", da: "2d", sa: "2d", g: 1, u: 1, size: 3, opc: 23, q: 1, cat: 5 },
    EM { mn: "fcvtzu", da: "2s", sa: "2s", g: 1, u: 1, size: 2, opc: 23, q: 0, cat: 5 },
    EM { mn: "fcvtas", da: "4h", sa: "4h", g: 25, u: 0, size: 1, opc: 25, q: 0, cat: 5 },
    EM { mn: "fcvtas", da: "8h", sa: "8h", g: 25, u: 0, size: 1, opc: 25, q: 1, cat: 5 },
    EM { mn: "fcvtas", da: "4s", sa: "4s", g: 1, u: 0, size: 0, opc: 25, q: 1, cat: 5 },
    EM { mn: "fcvtas", da: "2d", sa: "2d", g: 1, u: 0, size: 1, opc: 25, q: 1, cat: 5 },
    EM { mn: "fcvtas", da: "2s", sa: "2s", g: 1, u: 0, size: 0, opc: 25, q: 0, cat: 5 },
    EM { mn: "fcvtau", da: "4h", sa: "4h", g: 25, u: 1, size: 1, opc: 25, q: 0, cat: 5 },
    EM { mn: "fcvtau", da: "8h", sa: "8h", g: 25, u: 1, size: 1, opc: 25, q: 1, cat: 5 },
    EM { mn: "fcvtau", da: "4s", sa: "4s", g: 1, u: 1, size: 0, opc: 25, q: 1, cat: 5 },
    EM { mn: "fcvtau", da: "2d", sa: "2d", g: 1, u: 1, size: 1, opc: 25, q: 1, cat: 5 },
    EM { mn: "fcvtau", da: "2s", sa: "2s", g: 1, u: 1, size: 0, opc: 25, q: 0, cat: 5 },
    EM { mn: "urecpe", da: "4s", sa: "4s", g: 1, u: 0, size: 2, opc: 25, q: 1, cat: 11 },
    EM { mn: "urecpe", da: "2s", sa: "2s", g: 1, u: 0, size: 2, opc: 25, q: 0, cat: 11 },
    EM { mn: "ursqrte", da: "4s", sa: "4s", g: 1, u: 1, size: 2, opc: 25, q: 1, cat: 11 },
    EM { mn: "ursqrte", da: "2s", sa: "2s", g: 1, u: 1, size: 2, opc: 25, q: 0, cat: 11 },
    EM { mn: "scvtf", da: "4h", sa: "4h", g: 25, u: 0, size: 1, opc: 27, q: 0, cat: 6 },
    EM { mn: "scvtf", da: "8h", sa: "8h", g: 25, u: 0, size: 1, opc: 27, q: 1, cat: 6 },
    EM { mn: "scvtf", da: "4s", sa: "4s", g: 1, u: 0, size: 0, opc: 27, q: 1, cat: 6 },
    EM { mn: "scvtf", da: "2d", sa: "2d", g: 1, u: 0, size: 1, opc: 27, q: 1, cat: 6 },
    EM { mn: "scvtf", da: "2s", sa: "2s", g: 1, u: 0, size: 0, opc: 27, q: 0, cat: 6 },
    EM { mn: "ucvtf", da: "4h", sa: "4h", g: 25, u: 1, size: 1, opc: 27, q: 0, cat: 6 },
    EM { mn: "ucvtf", da: "8h", sa: "8h", g: 25, u: 1, size: 1, opc: 27, q: 1, cat: 6 },
    EM { mn: "ucvtf", da: "4s", sa: "4s", g: 1, u: 1, size: 0, opc: 27, q: 1, cat: 6 },
    EM { mn: "ucvtf", da: "2d", sa: "2d", g: 1, u: 1, size: 1, opc: 27, q: 1, cat: 6 },
    EM { mn: "ucvtf", da: "2s", sa: "2s", g: 1, u: 1, size: 0, opc: 27, q: 0, cat: 6 },
    EM { mn: "frecpe", da: "4h", sa: "4h", g: 25, u: 0, size: 3, opc: 27, q: 0, cat: 11 },
    EM { mn: "frecpe", da: "8h", sa: "8h", g: 25, u: 0, size: 3, opc: 27, q: 1, cat: 11 },
    EM { mn: "frecpe", da: "4s", sa: "4s", g: 1, u: 0, size: 2, opc: 27, q: 1, cat: 11 },
    EM { mn: "frecpe", da: "2d", sa: "2d", g: 1, u: 0, size: 3, opc: 27, q: 1, cat: 11 },
    EM { mn: "frecpe", da: "2s", sa: "2s", g: 1, u: 0, size: 2, opc: 27, q: 0, cat: 11 },
    EM { mn: "frsqrte", da: "4h", sa: "4h", g: 25, u: 1, size: 3, opc: 27, q: 0, cat: 11 },
    EM { mn: "frsqrte", da: "8h", sa: "8h", g: 25, u: 1, size: 3, opc: 27, q: 1, cat: 11 },
    EM { mn: "frsqrte", da: "4s", sa: "4s", g: 1, u: 1, size: 2, opc: 27, q: 1, cat: 11 },
    EM { mn: "frsqrte", da: "2d", sa: "2d", g: 1, u: 1, size: 3, opc: 27, q: 1, cat: 11 },
    EM { mn: "frsqrte", da: "2s", sa: "2s", g: 1, u: 1, size: 2, opc: 27, q: 0, cat: 11 },
    EM { mn: "fsqrt", da: "4h", sa: "4h", g: 25, u: 1, size: 3, opc: 31, q: 0, cat: 11 },
    EM { mn: "fsqrt", da: "8h", sa: "8h", g: 25, u: 1, size: 3, opc: 31, q: 1, cat: 11 },
    EM { mn: "fsqrt", da: "4s", sa: "4s", g: 1, u: 1, size: 2, opc: 31, q: 1, cat: 11 },
    EM { mn: "fsqrt", da: "2d", sa: "2d", g: 1, u: 1, size: 3, opc: 31, q: 1, cat: 11 },
    EM { mn: "fsqrt", da: "2s", sa: "2s", g: 1, u: 1, size: 2, opc: 31, q: 0, cat: 11 },
] }


fn find3(base: &str) -> Option<&'static E3> { table3().iter().find(|o| o.n == base) }
fn misc_find(mn: &str, da: &str, sa: &str) -> Option<&'static EM> {
    misc_table().iter().find(|o| o.mn == mn && o.da == da && o.sa == sa)
}

/// 第三片 2 组决策: rc=1 表示交回 C 前置链。
pub(crate) fn decide3(mn: &str, rest: &str) -> (i32, Vec<u32>, String) {
    const M_SHLL: i32 = 12;
    const A3_NARROW: i32 = 2;
    const A3_LONG: i32 = 0;
    const WIDE: [&str; 4] = ["8h", "4s", "2d", "1q"];
    const NAR: [[&str; 2]; 4] = [["8b","16b"],["4h","8h"],["2s","4s"],["1d","2d"]];
    /* ---- asm_3v ---- */
    let q = mn.len() > 1 && mn.as_bytes()[mn.len()-1] == b'2';
    let base = if q { &mn[..mn.len()-1] } else { mn };
    // snprintf(base,16,"%.*s", ml-Q, mn): 截断 15 字节
    let base = base.to_string(); // FIX57 全长查表
    if let Some(o) = find3(&base) {
        let tok = strtok_comma(rest, 3);
        if tok.len() != 3 { return bad(format!("{}: 需要 vD.T, vN.T, vM.T", mn)); }
        let mut reg = [0u32;3]; let mut arr = [String::new(),String::new(),String::new()];
        for k in 0..3 {
            let z = sf_parse_reg(&tok[k]);
            if z.is_none() || !tok[k].starts_with('v') || z.as_ref().unwrap().2 >= 0 {
                return bad(format!("{}: 需要带排列的向量寄存器 '{}'", mn, tok[k]));
            }
            reg[k] = z.as_ref().unwrap().0; arr[k] = z.unwrap().1;
        }
        let qi = if q { 1usize } else { 0 };
        let mut size = 4usize;
        for k in 0..4 {
            let want = if o.cat == A3_NARROW { NAR[k][qi] } else { WIDE[k] };
            if arr[0] == want { size = k; break; }
        }
        if size == 4 {
            return bad(format!("{}: 目标排列 '{}' 与 {} 后缀不匹配", mn, arr[0],
                               if q { "2" } else { "无" }));
        }
        if o.allow & (1u32 << size) == 0 {
            return bad(format!("{}: 排列 {} 违反官方 size 约束 (UNDEFINED/RESERVED)", mn, arr[0]));
        }
        let (w1, w2) = if o.cat == A3_LONG { (NAR[size][qi], NAR[size][qi]) }
                       else if o.cat == 1 { (WIDE[size], NAR[size][qi]) }
                       else { (WIDE[size], WIDE[size]) };
        if arr[1] != w1 || arr[2] != w2 {
            return bad(format!("{}: 排列应为 {}, {}, {}", mn,
                               if o.cat == A3_NARROW { NAR[size][qi] } else { WIDE[size] },
                               w1, w2));
        }
        let w = ((q as u32) << 30) | (o.u << 29) | (0x0Eu32 << 24) |
                ((size as u32) << 22) | (1 << 21) | (reg[2] << 16) |
                (o.opc << 12) | (reg[1] << 5) | reg[0];
        return hit(Ok(vec![w]));
    }
    /* ---- asm_misc: FCMGT/FCMGE/FCMEQ/FCMLE/FCMLT (zero) #0.0 形式;
     * FIX63: 整数 CMGT/CMGE/CMEQ/CMLE/CMLT (zero) #0 形式同面
     * (C phase37 补表 M_ICMP0, Rust misc 表此前未镜像 35 项)。 ---- */
    if matches!(mn, "fcmgt" | "fcmge" | "fcmeq" | "fcmle" | "fcmlt"
                    | "cmgt" | "cmge" | "cmeq" | "cmle" | "cmlt") {
        const M_CMP0: i32 = 13;
        const M_ICMP0: i32 = 14; // FIX63
        let is_int = mn.starts_with('c');
        let tok = strtok_comma(rest, 3);
        if tok.len() == 3 && tok[2].starts_with('#') {
            if if is_int { tok[2] != "#0" }
               else { tok[2] != "#0.0" && tok[2] != "#0" } {
                return bad(format!("{}: 向量比较立即数仅支持 {}",
                                   mn, if is_int { "#0" } else { "#0.0" }));
            }
            let z0 = sf_parse_reg(&tok[0]);
            let z1 = sf_parse_reg(&tok[1]);
            if z0.is_none() || z1.is_none()
                || !tok[0].starts_with('v') || !tok[1].starts_with('v') {
                return bad(format!("{}: 操作数应为 vD.T, vN.T, #0.0", mn));
            }
            let (r0, a0, _) = z0.unwrap();
            let (r1, a1, _) = z1.unwrap();
            let o = misc_find(mn, &a0, &a1);
            if o.is_none() || o.unwrap().cat != if is_int { M_ICMP0 } else { M_CMP0 } {
                return bad(format!("{}: 排列 {}, {} 不支持", mn, a0, a1));
            }
            let o = o.unwrap();
            let w = (o.q << 30) | (o.u << 29) | (0x0Eu32 << 24) |
                    (o.size << 22) | (1 << 21) | (o.g << 16) |
                    (o.opc << 11) | (r1 << 5) | r0;
            return hit(Ok(vec![w]));
        }
        if tok.len() == 3 && !tok[2].starts_with('v') && tok[0].starts_with('v') {
            return bad(format!("{}: 第三个操作数应为 #0.0", mn));
        }
        /* 两操作数/向量三操作数形式交回 C 前置链 (asm_simd_fp) */
        return (1, vec![], String::new());
    }
    /* ---- asm_misc ---- */
    {
        let tok = strtok_comma(rest, 3);
        if tok.len() == 2 {
            let mut reg = [0u32;2]; let mut arr = [String::new(),String::new()];
            let mut ok = true;
            for k in 0..2 {
                let z = sf_parse_reg(&tok[k]);
                if z.is_none() || !tok[k].starts_with('v') || z.as_ref().unwrap().2 >= 0 {
                    ok = false; break;
                }
                reg[k] = z.as_ref().unwrap().0; arr[k] = z.unwrap().1;
            }
            if ok {
                let o = misc_find(mn, &arr[0], &arr[1]);
                if o.is_none() || o.unwrap().cat == M_SHLL {
                    if misc_table().iter().any(|x| x.mn == mn && x.cat != M_SHLL) {
                        return bad(format!("{}: 排列 {}, {} 与官方 Assembler Symbols 不符 (或 size=11 RESERVED)",
                                           mn, arr[0], arr[1]));
                    }
                    return (1, vec![], String::new());
                }
                let o = o.unwrap();
                let w = (o.q << 30) | (o.u << 29) | (0x0Eu32 << 24) |
                        (o.size << 22) | (1 << 21) | (o.g << 16) |
                        (o.opc << 11) | (reg[1] << 5) | reg[0];
                return hit(Ok(vec![w]));
            }
        }
    }
    (1, vec![], String::new())
}

/// C ABI: SIMD/FP 前置组第三片决策。
/// # Safety
/// mn/rest 为 NUL 结尾 C 字符串; out 指向单个 UkRsInstrOut。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_asm_vprefix3(
    mn: *const c_char, rest: *const c_char, out: *mut UkRsInstrOut,
) -> c_int {
    catch_unwind(|| {
        if mn.is_null() || rest.is_null() || out.is_null() { return -99; }
        let m = match CStr::from_ptr(mn).to_str() { Ok(x) => x, Err(_) => return -99 };
        let r = match CStr::from_ptr(rest).to_str() { Ok(x) => x, Err(_) => return -99 };
        let (rc, ws, e) = decide3(m, r);
        let mut o = UkRsInstrOut::default();
        o.rc = rc; o.nwords = ws.len().min(16) as u32;
        for (i, w) in ws.iter().take(16).enumerate() { o.words[i] = *w; }
        if rc == -1 {
            let z = e.as_bytes(); let k = z.len().min(255);
            unsafe {
                std::ptr::copy_nonoverlapping(z.as_ptr(), o.err.as_mut_ptr() as *mut u8, k);
                o.err[k] = 0;
            }
        }
        unsafe { *out = o; }
        0
    }).unwrap_or(-99)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tables() { assert_eq!(table3().len(), 26); assert_eq!(misc_table().len(), 320); } // FIX63 +35 ICMP0
    #[test]
    fn three_v() { assert_eq!(decide3("saddl","v0.8h, v1.8b, v2.8b").0, 0); }
    #[test]
    fn three_v2() { assert_eq!(decide3("saddl2","v0.8h, v1.16b, v2.16b").0, 0); }
    #[test]
    fn misc_ok() { assert_eq!(decide3("rev64","v0.16b, v1.16b").0, 0); }
    #[test]
    fn miss() { assert_eq!(decide3("zip1","v0.8b, v1.8b, v2.8b").0, 1); }
    #[test]
    fn cmp0() {
        assert_eq!(decide3("fcmgt","v0.4s, v1.4s, #0.0").0, 0);
        assert_eq!(decide3("fcmlt","v0.8h, v1.8h, #0").0, 0);
        assert_eq!(decide3("fcmgt","v0.4s, v1.4s, #1.0").0, -1);
        assert_eq!(decide3("fcmgt","v0.8b, v1.8b, #0.0").0, -1);
        assert_eq!(decide3("fcmgt","v0.4s, v1.4s, v2.4s").0, 1);
        assert_eq!(decide3("fcmgt","v0.4s, v1.4s").0, 1);
        // FIX63 整数 CMP0
        assert_eq!(decide3("cmeq","v0.16b, v1.16b, #0").1, vec![0x4E209820]);
        assert_eq!(decide3("cmgt","v0.4s, v1.4s, #0").0, 0);
        assert_eq!(decide3("cmlt","v0.2d, v1.2d, #0").0, 0);
        assert_eq!(decide3("cmeq","v0.16b, v1.16b, #0.0").0, -1);
        assert_eq!(decide3("cmeq","v0.1d, v1.1d, #0").0, -1);
        assert_eq!(decide3("cmeq","v0.16b, v1.16b, v2.16b").0, 1);
    }
}
