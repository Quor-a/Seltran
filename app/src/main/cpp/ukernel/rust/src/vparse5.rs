//! 阶段 2 第十五步: SIMD/FP 前置组第五片 (intreduce) 走 Rust。
//!
//! `asm_intreduce` 的三类决策 (标量跨通道缩减 / 向量 pairwise /
//! ADDP 标量特例) 搬进 Rust, 复用 crate 内 `enc2::encode2` 的
//! kind 46 (`e_intacross`) / 47 (`e_pair3`) / 40 (`e_fppair`),
//! 两张表由脚本从 C 源确定性生成, 与汇编/反汇编共用官方定义。
//! C 包装只剩 `emit32`。
//!
//! 三份无共享实现:
//!   - C:      `asm_intreduce_c` 真实发射
//!   - Rust:   `uk_rs_asm_vprefix5`
//!   - Python: `tools/rust_vprefix5_diff.py` 从 C 源独立解析表 + 决策/编码模型

use std::ffi::{c_char, c_int, CStr};
use std::panic::catch_unwind;

use crate::instr::UkRsInstrOut;
use crate::enc2::encode2;
use crate::vparse::{bad, hit, sf_arrange, sf_parse_reg, strtok_comma};

#[derive(Clone, Copy)]
pub struct IA { pub n: &'static str, pub u: u32, pub opc: u32, pub widen: u32 }
#[derive(Clone, Copy)]
pub struct P3 { pub n: &'static str, pub u: u32, pub opc: u32 }

fn intacross_table() -> &'static [IA] { &[
    IA { n: "addv", u: 0, opc: 27, widen: 0 },
    IA { n: "saddlv", u: 0, opc: 3, widen: 1 },
    IA { n: "uaddlv", u: 1, opc: 3, widen: 1 },
    IA { n: "smaxv", u: 0, opc: 10, widen: 0 },
    IA { n: "umaxv", u: 1, opc: 10, widen: 0 },
    IA { n: "sminv", u: 0, opc: 26, widen: 0 },
    IA { n: "uminv", u: 1, opc: 26, widen: 0 },
] }
fn pair3_table() -> &'static [P3] { &[
    P3 { n: "addp", u: 0, opc: 23 },
    P3 { n: "smaxp", u: 0, opc: 20 },
    P3 { n: "umaxp", u: 1, opc: 20 },
    P3 { n: "sminp", u: 0, opc: 21 },
    P3 { n: "uminp", u: 1, opc: 21 },
] }

fn enc_word(kind: u32, a: &[u64]) -> Result<Vec<u32>, String> {
    encode2(kind, a).map(|w| vec![w])
}

/// 对齐 C `intred_scalar`: bN/hN/sN/dN + strtoul(...,10) (前导空白/符号)。
fn intred_scalar(s: &str) -> Option<(u8, u32)> {
    let b = s.as_bytes();
    if b.is_empty() || !matches!(b[0], b'b'|b'h'|b's'|b'd') { return None; }
    // 复刻 C strtoul(s+1,&end,10): 前导 isspace、可选 +/-、全串数字、
    // end != s+1、*end==0、v<=31 (负号取模后超 31 被拒, -0 通过)。
    let mut q = s[1..].trim_start_matches(|c: char| matches!(c, ' '|'\t'|'\n'|'\u{0b}'|'\u{0c}'|'\r'));
    let neg = if q.starts_with('+') { q = &q[1..]; false }
              else if q.starts_with('-') { q = &q[1..]; true }
              else { false };
    if q.is_empty() || !q.bytes().all(|c| c.is_ascii_digit()) { return None; }
    let v = q.parse::<u64>().unwrap_or(u64::MAX);
    if neg && v != 0 { return None; }
    if v > 31 { return None; }
    Some((b[0], v as u32))
}

/// 第五片决策: rc=1 表示交回 C 前置链。
pub(crate) fn decide5(mn: &str, rest: &str) -> (i32, Vec<u32>, String) {
    let mut cls = 0;
    let ia = intacross_table().iter().find(|o| o.n == mn);
    let p3 = pair3_table().iter().find(|o| o.n == mn);
    if ia.is_some() { cls = 1; } else if p3.is_some() { cls = 2; }
    else if mn == "addp" { cls = 3; }
    if cls == 0 { return (1, vec![], String::new()); }
    let tok = strtok_comma(rest, 3);
    if cls == 2 && mn == "addp" && tok.len() == 2 { cls = 3; }

    /* ---- cls 1: 标量跨通道缩减 ---- */
    if cls == 1 {
        let o = ia.unwrap();
        if tok.len() != 2 {
            return bad(format!("{}: 需要 2 个操作数 (标量目标, 向量源)", mn));
        }
        let (la, rd) = match intred_scalar(&tok[0]) { Some(x) => x, None => return bad(format!(
            "{}: 目标应为 bN/hN/sN/dN, 源应为 vN.8b|16b|4h|8h|2s|4s", mn)) };
        let z = if tok[1].starts_with('v') { sf_parse_reg(&tok[1]) } else { None };
        let (reg1, arr1) = match z { Some(x) => (x.0, x.1), _ => return bad(format!(
            "{}: 目标应为 bN/hN/sN/dN, 源应为 vN.8b|16b|4h|8h|2s|4s", mn)) };
        let (q, size) = match sf_arrange(&arr1) { Some(x) => x, None => return bad(format!(
            "{}: 目标应为 bN/hN/sN/dN, 源应为 vN.8b|16b|4h|8h|2s|4s", mn)) };
        if size == 3 { return bad(format!("{}: 2D 源排列按官方位图为 UNDEFINED", mn)); }
        if size == 2 && q == 0 {
            return bad(format!("{}: 2S 源 (size=10,Q=0) 按官方位图为 UNDEFINED", mn));
        }
        let lb = arr1.as_bytes().last().copied().unwrap_or(0);
        if o.widen != 0 {
            let want: u8 = if lb == b'b' { b'h' } else if lb == b'h' { b's' } else { b'd' };
            if la != want {
                return bad(format!("{}: 加宽缩减目标应为 {}N (源元素 {} 的 2 倍宽)", mn,
                                   want as char, lb as char));
            }
        } else if la != lb {
            return bad(format!("{}: 目标标量宽度 {} 与源元素 {} 不符", mn, la as char, lb as char));
        }
        return hit(enc_word(46, &[q as u64, o.u as u64, size as u64,
                                 o.opc as u64, reg1 as u64, rd as u64]));
    }

    /* ---- cls 2: 向量 pairwise ---- */
    if cls == 2 {
        let o = p3.unwrap();
        if tok.len() != 3 { return bad(format!("{}: 需要 3 个同排列向量操作数", mn)); }
        let mut reg = [0u32;3]; let mut arr = [String::new(),String::new(),String::new()];
        let mut sa = [0u32;3]; let mut q = 0u32;
        for k in 0..3 {
            let z = if tok[k].starts_with('v') { sf_parse_reg(&tok[k]) } else { None };
            let z = match z { Some(x) => x, _ => return bad(format!(
                "{}: 非法向量排列 '{}' (应为 8b..2d)", mn, tok[k])) };
            let (qq, ss) = match sf_arrange(&z.1) { Some(x) => x, None => return bad(format!(
                "{}: 非法向量排列 '{}' (应为 8b..2d)", mn, tok[k])) };
            reg[k] = z.0; arr[k] = z.1; sa[k] = ss;
            if k == 0 { q = qq; }
            if k > 0 && (sa[k] != sa[0] || arr[k] != arr[0]) {
                return bad(format!("{}: 三个操作数排列必须一致", mn));
            }
        }
        let size = sa[0];
        if size == 3 && q == 0 { return bad(format!("{}: 2D 需 Q=1 (官方 UNDEFINED)", mn)); }
        if size == 3 && mn != "addp" {
            return bad(format!("{}: 2D 排列仅 ADDP 支持 (MAXP/MINP 官方 UNDEFINED)", mn));
        }
        return hit(enc_word(47, &[q as u64, o.u as u64, size as u64,
                                 reg[2] as u64, o.opc as u64,
                                 reg[1] as u64, reg[0] as u64]));
    }

    /* ---- cls 3: ADDP (scalar): dD, vN.2d ---- */
    if tok.len() != 2 { return bad("addp (scalar): 应为 dN, vN.2d".into()); }
    let (la, rd) = match intred_scalar(&tok[0]) { Some(x) => x, None => return bad(
        "addp (scalar): 应为 dN, vN.2d".into()) };
    let z = if tok.len() == 2 && la == b'd' && tok[1].starts_with('v') {
        sf_parse_reg(&tok[1])
    } else { None };
    let reg1 = match z { Some(x) if x.1 == "2d" => x.0,
        _ => return bad("addp (scalar): 应为 dN, vN.2d".into()) };
    hit(enc_word(40, &[0, 1, 1, 0x1Bu64, reg1 as u64, rd as u64]))
}

/// C ABI: SIMD/FP 前置组第五片决策。
/// # Safety
/// mn/rest 为 NUL 结尾 C 字符串; out 指向单个 UkRsInstrOut。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_asm_vprefix5(
    mn: *const c_char, rest: *const c_char, out: *mut UkRsInstrOut,
) -> c_int {
    catch_unwind(|| {
        if mn.is_null() || rest.is_null() || out.is_null() { return -99; }
        let m = match CStr::from_ptr(mn).to_str() { Ok(x) => x, Err(_) => return -99 };
        let r = match CStr::from_ptr(rest).to_str() { Ok(x) => x, Err(_) => return -99 };
        let (rc, ws, e) = decide5(m, r);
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
    fn tables() { assert_eq!(intacross_table().len(), 7); assert_eq!(pair3_table().len(), 5); }
    #[test]
    fn addv_ok() { assert_eq!(decide5("addv","b0, v1.8b").0, 0); }
    #[test]
    fn widen_ok() { assert_eq!(decide5("saddlv","h0, v1.8b").0, 0); }
    #[test]
    fn pair3_ok() { assert_eq!(decide5("smaxp","v0.8b, v1.8b, v2.8b").0, 0); }
    #[test]
    fn addp_scalar() { assert_eq!(decide5("addp","d0, v1.2d").0, 0); }
    #[test]
    fn miss() { assert_eq!(decide5("zip1","v0.8b, v1.8b, v2.8b").0, 1); }
    #[test]
    fn undef() { assert_eq!(decide5("addv","b0, v1.2d").0, -1); }
}
