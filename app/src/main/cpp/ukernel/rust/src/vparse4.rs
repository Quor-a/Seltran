//! 阶段 2 第十四步: SIMD/FP 前置组第四片 (widen/narrow) 走 Rust。
//!
//! `asm_widen` (SSHLL/USHLL/SXTL/UXTL/SHLL + "2" 后缀 + 移位立即数)
//! 与 `asm_narrow` (SHRN/RSHRN/SQSHRN/... 8 项 + "2" 后缀) 的**决策**
//! 搬进 Rust, 复用 crate 内 `enc2::encode2` 的 kind 30 (e_shift_imm)
//! 与 kind 41 (e_shll), 两张表由脚本从 C 源确定性生成。
//! C 包装只剩 `emit32`。
//!
//! 三份无共享实现:
//!   - C:      `asm_widen_c` / `asm_narrow_c` 真实发射
//!   - Rust:   `uk_rs_asm_vprefix4`
//!   - Python: `tools/rust_vprefix4_diff.py` 从 C 源独立解析表 + 决策/编码模型

use std::ffi::{c_char, c_int, CStr};
use std::panic::catch_unwind;

use crate::instr::UkRsInstrOut;
use crate::enc2::encode2;
use crate::vparse::{bad, hit, parse_c_ulong, sf_parse_reg, strtok_comma};

#[derive(Clone, Copy)]
pub struct EW { pub n: &'static str, pub u: u32, pub alias: i32 }
#[derive(Clone, Copy)]
pub struct EN { pub n: &'static str, pub u: u32, pub opc5: u32 }

fn widen_table() -> &'static [EW] { &[
    EW { n: "sshll", u: 0, alias: 0 },
    EW { n: "ushll", u: 1, alias: 0 },
    EW { n: "sxtl", u: 0, alias: 1 },
    EW { n: "uxtl", u: 1, alias: 1 },
    EW { n: "shll", u: 1, alias: 2 },
] }
fn narrow_table() -> &'static [EN] { &[
    EN { n: "shrn", u: 0, opc5: 16 },
    EN { n: "sqshrun", u: 1, opc5: 16 },
    EN { n: "rshrn", u: 0, opc5: 17 },
    EN { n: "sqrshrun", u: 1, opc5: 17 },
    EN { n: "sqshrn", u: 0, opc5: 18 },
    EN { n: "uqshrn", u: 1, opc5: 18 },
    EN { n: "sqrshrn", u: 0, opc5: 19 },
    EN { n: "uqrshrn", u: 1, opc5: 19 },
] }

fn enc_word(kind: u32, a: &[u64]) -> Result<Vec<u32>, String> {
    encode2(kind, a).map(|w| vec![w])
}

/// 第四片 2 组决策: rc=1 表示交回 C 前置链。
pub(crate) fn decide4(mn: &str, rest: &str) -> (i32, Vec<u32>, String) {
    let q = mn.len() > 1 && mn.as_bytes()[mn.len()-1] == b'2';
    let ml_q = mn.len() - if q { 1 } else { 0 };
    let base = &mn[..ml_q];
    let qu = q as u32;

    /* ---- asm_widen (业务链在 asm_narrow 之前) ---- */
    let ow = widen_table().iter().find(|o| o.n.len() == ml_q && base.as_bytes() == o.n.as_bytes());
    if let Some(o) = ow {
        let alias = o.alias; let by_elem = alias == 2;
        let tok = strtok_comma(rest, 3);
        let need = if alias == 1 { 2 } else { 3 };
        if tok.len() != need {
            return bad(format!("{}: 需要 vD.T, vN.T{}", mn, if alias == 1 { "" } else { ", #shift" }));
        }
        if alias != 1 && !tok[2].starts_with('#') { return bad(format!("{}: 需要 #shift", mn)); }
        let mut reg = [0u32;2]; let mut arr = [String::new(),String::new()];
        for k in 0..2 {
            let z = sf_parse_reg(&tok[k]);
            if z.is_none() || !tok[k].starts_with('v') || z.as_ref().unwrap().2 >= 0 {
                return bad(format!("{}: 需要带排列的向量寄存器 '{}'", mn, tok[k]));
            }
            reg[k] = z.as_ref().unwrap().0; arr[k] = z.unwrap().1;
        }
        let (esz, size, sa) = match arr[0].as_str() {
            "8h" => (8u64, 0u64, if q { "16b" } else { "8b" }),
            "4s" => (16, 1, if q { "8h" } else { "4h" }),
            "2d" => (32, 2, if q { "4s" } else { "2s" }),
            _ => return bad(format!("{}: 目标排列应为 8h/4s/2d", mn)),
        };
        if arr[1] != sa {
            return bad(format!("{}: 源排列与 {} 后缀不匹配 (应为 {})", mn,
                               if q { "2" } else { "无" }, sa));
        }
        let mut sh: u64 = 0;
        if alias != 1 {
            sh = match parse_c_ulong(&tok[2][1..]) {
                Some(x) => x, None => return bad(format!("{}: 非法移位立即数 '{}'", mn, tok[2])),
            };
        }
        if by_elem {
            if sh != esz {
                return bad(format!("{}: by-element-size 变体移位量应为 #{} (官方 #esize)", mn, esz));
            }
            return hit(enc_word(41, &[qu as u64, size, reg[1] as u64, reg[0] as u64]));
        }
        if sh >= esz && alias != 1 {
            return bad(format!("{}: 左移量应为 0..{} (官方 0..esize-1)", mn, esz-1));
        }
        let mut immh = (esz + sh) >> 3; let mut immb = (esz + sh) & 7;
        if alias == 1 { immh = 1u64 << size; immb = 0; }
        if immh == 0 || (immh & 8) != 0 { return bad(format!("{}: immh 违反官方约束", mn)); }
        return hit(enc_word(30, &[qu as u64, o.u as u64, immh, immb, 0x14u64,
                                  reg[1] as u64, reg[0] as u64]));
    }

    /* ---- asm_narrow ---- */
    if let Some(o) = narrow_table().iter().find(|x| x.n.len() == ml_q && base.as_bytes() == x.n.as_bytes()) {
        let tok = strtok_comma(rest, 3);
        if tok.len() != 3 || !tok[2].starts_with('#') {
            return bad(format!("{}: 需要 vD.T, vN.T, #shift", mn));
        }
        if !tok[0].starts_with('v') {   /* 标量饱和窄化 (phase34) */
            if q || (o.opc5 == 16 && o.u == 0) || (o.opc5 == 17 && o.u == 0) {
                return bad(format!("{}: 无此标量形 (非饱和 shrn/rshrn 仅向量)", mn));
            }
            let mut reg = [0u32;2]; let mut arr = [String::new(),String::new()];
            for k in 0..2 {
                let z = sf_parse_reg(&tok[k]);
                if z.is_none() || z.as_ref().unwrap().2 >= 0 {
                    return bad(format!("{}: 需要标量寄存器 '{}'", mn, tok[k]));
                }
                reg[k] = z.as_ref().unwrap().0; arr[k] = z.unwrap().1;
            }
            let esz = match (arr[0].as_str(), arr[1].as_str()) {
                ("b", "h") => 8u64, ("h", "s") => 16, ("s", "d") => 32,
                _ => return bad(format!("{}: 标量形应为 bN,hN | hN,sN | sN,dN", mn)),
            };
            let sh = match parse_c_ulong(&tok[2][1..]) {
                Some(x) => x, None => return bad(format!("{}: 右移量应为 1..{}", mn, esz)),
            };
            if sh < 1 || sh > esz { return bad(format!("{}: 右移量应为 1..{}", mn, esz)); }
            let immval = 2*esz - sh;
            return hit(enc_word(30, &[1, o.u as u64, immval >> 3, immval & 7,
                                      o.opc5 as u64, reg[1] as u64, reg[0] as u64])
                       .map(|v| vec![v[0] | (1u32 << 28)]));
        }
        let mut reg = [0u32;2]; let mut arr = [String::new(),String::new()];
        for k in 0..2 {
            let z = sf_parse_reg(&tok[k]);
            if z.is_none() || !tok[k].starts_with('v') || z.as_ref().unwrap().2 >= 0 {
                return bad(format!("{}: 需要带排列的向量寄存器 '{}'", mn, tok[k]));
            }
            reg[k] = z.as_ref().unwrap().0; arr[k] = z.unwrap().1;
        }
        let (esz, da, sa) = match arr[0].as_str() {
            "8b" | "16b" => (8u64, if q { "16b" } else { "8b" }, "8h"),
            "4h" | "8h" => (16, if q { "8h" } else { "4h" }, "4s"),
            "2s" | "4s" => (32, if q { "4s" } else { "2s" }, "2d"),
            _ => return bad(format!("{}: 目标排列应为 8b/16b, 4h/8h, 2s/4s", mn)),
        };
        if arr[0] != da || arr[1] != sa {
            return bad(format!("{}: 排列与 {} 后缀不匹配 (应为 {}, {})", mn,
                               if q { "2" } else { "无" }, da, sa));
        }
        let sh = match parse_c_ulong(&tok[2][1..]) {
            Some(x) => x, None => return bad(format!("{}: 右移量应为 1..{}", mn, esz)),
        };
        if sh < 1 || sh > esz { return bad(format!("{}: 右移量应为 1..{}", mn, esz)); }
        let immval = 2*esz - sh;
        let immh = immval >> 3; let immb = immval & 7;
        if immh == 0 || (immh & 8) != 0 {
            return bad(format!("{}: immh 违反官方约束 (UNDEFINED)", mn));
        }
        return hit(enc_word(30, &[qu as u64, o.u as u64, immh, immb, o.opc5 as u64,
                                  reg[1] as u64, reg[0] as u64]));
    }
    (1, vec![], String::new())
}

/// C ABI: SIMD/FP 前置组第四片决策。
/// # Safety
/// mn/rest 为 NUL 结尾 C 字符串; out 指向单个 UkRsInstrOut。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_asm_vprefix4(
    mn: *const c_char, rest: *const c_char, out: *mut UkRsInstrOut,
) -> c_int {
    catch_unwind(|| {
        if mn.is_null() || rest.is_null() || out.is_null() { return -99; }
        let m = match CStr::from_ptr(mn).to_str() { Ok(x) => x, Err(_) => return -99 };
        let r = match CStr::from_ptr(rest).to_str() { Ok(x) => x, Err(_) => return -99 };
        let (rc, ws, e) = decide4(m, r);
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
    fn tables() { assert_eq!(widen_table().len(), 5); assert_eq!(narrow_table().len(), 8); }
    #[test]
    fn widen_ok() { assert_eq!(decide4("sshll","v0.8h, v1.8b, #0").0, 0); }
    #[test]
    fn sxtl_ok() { assert_eq!(decide4("sxtl","v0.8h, v1.8b").0, 0); }
    #[test]
    fn shll_ok() { assert_eq!(decide4("shll","v0.8h, v1.8b, #8").0, 0); }
    #[test]
    fn narrow_ok() { assert_eq!(decide4("shrn","v0.8b, v1.8h, #1").0, 0); }
    #[test]
    fn miss() { assert_eq!(decide4("zip1","v0.8b, v1.8b, v2.8b").0, 1); }
}
