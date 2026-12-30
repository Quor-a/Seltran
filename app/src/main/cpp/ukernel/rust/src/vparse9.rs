//! 阶段 2 第十九步: SIMD/FP 前置组第九片 (modi) 走 Rust。
//!
//! `asm_modi` (MOVI/MVNI/ORR/BIC/FMOV 向量立即数, 复用 enc2 kind 45
//! `e_modi`) 的解析与决策搬进 Rust; C 包装 `asm_vprefix9_wrap` 只剩
//! `emit32`。复刻 `snprintf(work,512)` 截断、`strtok` 前 4 token、
//! `strtoull(...,0)` + errno、`strtod` (`sf_fpimm`)、`sf_imm8` 的
//! VFPExpandImm 逆运算与回验 (含 float->half 软件转换)、lsl/msl
//! 移位、2D 位模式变体与官方 UNDEFINED 组合。
//!
//! 三份无共享实现:
//!   - C:      `asm_modi_c` 真实发射
//!   - Rust:   `uk_rs_asm_vprefix9`
//!   - Python: `tools/rust_vprefix9_diff.py` 独立决策/编码/浮点展开模型

use std::ffi::{c_char, c_int, CStr};
use std::panic::catch_unwind;

use crate::instr::UkRsInstrOut;
use crate::enc2::encode2;
use crate::vparse::{bad, hit, parse_c_ulong};

fn encw(a: &[u64]) -> Result<Vec<u32>, String> { encode2(45, a).map(|w| vec![w]) }
fn trim(s: &str) -> &str { s.trim_matches(|c: char| c.is_ascii_whitespace()) }
fn strtok4(rest: &str) -> Vec<String> {
    let mut out = Vec::new();
    let b = &rest.as_bytes()[..rest.len().min(511)];
    let mut i = 0;
    while i < b.len() && out.len() < 4 {
        while i < b.len() && b[i] == b',' { i += 1; }
        if i >= b.len() { break; }
        let st = i;
        while i < b.len() && b[i] != b',' { i += 1; }
        out.push(trim(&String::from_utf8_lossy(&b[st..i])).to_string());
    }
    out
}
/// C sf_fpimm: strtod(s+1,&end) 且 end!=s+1 && !*end。
/// Rust `parse::<f64>` 覆盖十进制有限值/inf/NaN 文本; 三方样本限定
/// 十进制以避开 C 的 hex-float 与 Rust/Python 的差异。
pub(crate) fn sf_fpimm(s: &str) -> Option<f64> {
    if !s.starts_with('#') { return None; }
    let t = &s[1..];
    if t.is_empty() { return None; }
    c_strtod(t)
}
/// 复刻 C strtod(s,&end,0) + `!*end`: 除十进制/inf/nan 外还接受
/// C99 十六进制浮点 `0xHH[.HH][p[+|-]dd]` (无 p 时指数 0)。
fn c_strtod(t: &str) -> Option<f64> {
    let (neg, t) = if t.starts_with('-') { (true, &t[1..]) }
                       else if t.starts_with('+') { (false, &t[1..]) }
                       else { (false, t) };
    if t.is_empty() { return None; }
    if t.len() >= 2 && (t.starts_with("0x") || t.starts_with("0X")) {
        let body = &t[2..];
        let pi = body.find(|c| c == 'p' || c == 'P');
        let mant = match pi { Some(i) => &body[..i], None => body };
        let exp: i32 = match pi {
            Some(i) => {
                let e = &body[i+1..];
                if e.is_empty() { return None; }
                let (en, d) = if e.starts_with('-') { (true, &e[1..]) }
                              else if e.starts_with('+') { (false, &e[1..]) }
                              else { (false, e) };
                if d.is_empty() || !d.bytes().all(|c| c.is_ascii_digit()) { return None; }
                let v = d.parse::<i64>().ok()? as i32 * if en { -1 } else { 1 };
                v
            }
            None => 0,
        };
        let (a, b) = match mant.find('.') {
            Some(i) => (&mant[..i], &mant[i+1..]),
            None => (mant, ""),
        };
        if a.is_empty() && b.is_empty() { return None; }
        let hd = |s: &str| -> Option<f64> {
            let mut v = 0f64;
            for c in s.bytes() {
                let d = (c as char).to_digit(16)?;
                v = v * 16.0 + d as f64;
            }
            Some(v)
        };
        let mut frac = 0f64; let mut scale = 1.0/16.0;
        for c in b.bytes() {
            let d = (c as char).to_digit(16)?;
            frac += d as f64 * scale; scale /= 16.0;
        }
        let v = (hd(a)? + frac) * 2f64.powi(exp);
        return Some(if neg { -v } else { v });
    }
    // 十进制 / inf / nan: Rust parse 覆盖, 但拒绝 Python 式下划线等 C 不接受的写法
    let v = t.parse::<f64>().ok()?;
    Some(if neg { -v } else { v })
}
/// float(f32) -> half(u16) 软件转换, 逐位复刻 C 的 sf_imm8 分支。
fn f32_to_half(f: f32) -> u16 {
    let fb = f.to_bits();
    let sg = fb >> 31;
    let e = (fb >> 23) & 0xFF;
    let m = fb & 0x7FFFFF;
    let eh = e as i32 - 127 + 15;
    let v = if f < 0.0 { -(f as f64) } else { f as f64 };
    if e == 0xFF {
        (sg << 15) as u16 | (31u16 << 10) | if m != 0 { 0x200 } else { 0 }
    } else if e == 0 || eh <= 0 {
        let scaled = v * 268435456.0;
        let fl = scaled as u64 as f64;
        let fp = scaled - fl;
        let mut mm = fl as u32;
        if fp > 0.5 || (fp == 0.5 && (mm & 1) != 0) { mm = mm.wrapping_add(1); }
        (sg << 15) as u16 | if mm >= 1024 { 1u16 << 10 } else { mm as u16 }
    } else if eh >= 31 {
        (sg << 15) as u16 | (31u16 << 10)
    } else {
        let top = m >> 13; let rem = m & 0x1FFF;
        let rnd = rem > 0x1000 || (rem == 0x1000 && (top & 1) != 0);
        let mut mm = top + if rnd { 1 } else { 0 };
        let mut eh2 = eh as u32;
        if mm == 1024 { mm = 0; eh2 += 1; }
        (sg << 15) as u16 | if eh2 >= 31 { 31u16 << 10 } else { (eh2 << 10) as u16 } | mm as u16
    }
}
/// VFPExpandImm 逆运算 + 回验, 复刻 C 的 sf_imm8。
pub(crate) fn sf_imm8(val: f64, esz: u32) -> Option<u32> {
    let bits: u64 = match esz {
        64 => val.to_bits(),
        32 => (val as f32).to_bits() as u64,
        _ => f32_to_half(val as f32) as u64,
    };
    let (a, bb, b, rep, low, chk) = match esz {
        64 => {
            if bits & ((1u64 << 48) - 1) != 0 { return None; }
            let a = (bits >> 63) & 1; let bb = (bits >> 62) & 1; let b = 1 - bb;
            let rep = (bits >> 54) & 0xFF; let low = (bits >> 48) & 0x3F;
            if rep != if b != 0 { 0xFF } else { 0 } { return None; }
            let chk = (a << 63) | (bb << 62)
                | ((if b != 0 { 0xFFu64 } else { 0 }) << 54) | (low << 48);
            (a, bb, b, rep, low, chk)
        }
        32 => {
            if bits & ((1u64 << 19) - 1) != 0 { return None; }
            let a = (bits >> 31) & 1; let bb = (bits >> 30) & 1; let b = 1 - bb;
            let rep = (bits >> 25) & 0x1F; let low = (bits >> 19) & 0x3F;
            if rep != if b != 0 { 0x1F } else { 0 } { return None; }
            let chk = (a << 31) | (bb << 30)
                | ((if b != 0 { 0x1Fu64 } else { 0 }) << 25) | (low << 19);
            (a, bb, b, rep, low, chk)
        }
        _ => {
            if bits & 0x3F != 0 { return None; }
            let a = (bits >> 15) & 1; let bb = (bits >> 14) & 1; let b = 1 - bb;
            let rep = (bits >> 12) & 0x3; let low = (bits >> 6) & 0x3F;
            if rep != if b != 0 { 0x3 } else { 0 } { return None; }
            let chk = (a << 15) | (bb << 14)
                | ((if b != 0 { 0x3u64 } else { 0 }) << 12) | (low << 6);
            (a, bb, b, rep, low, chk)
        }
    };
    let _ = (rep, bb);
    let imm8 = ((a << 7) | (b << 6) | low) as u32;
    if chk != bits { return None; }
    Some(imm8)
}
/// C strtoull(tok+1,&e,0) + `errno` 检查; 溢出视为失败。
fn strtoull0(s: &str) -> Option<u64> {
    if s.is_empty() { return Some(0); }   // C: 空串返回 0 且 *e==0
    // C strtoull(s,&e,0) 自己接受前导 +/-, 结果按 u64 wrapping 取负
    let (neg, body) = if s.starts_with('-') { (true, &s[1..]) }
                      else if s.starts_with('+') { (false, &s[1..]) }
                      else { (false, s) };
    let s = body;
    // C 直接调 strtoull 且只检查 *e/errno: 空串返回 0 且 *e==0, 视为成功
    if s.is_empty() { return Some(0); }
    // decode phase99: 0b/0B 二进制
    let (radix, st) = if s.len() >= 2 && (s.starts_with("0x") || s.starts_with("0X")) {
        (16, 2)
    } else if s.len() >= 2 && (s.starts_with("0b") || s.starts_with("0B")) {
        (2, 2)
    } else if s.starts_with('0') { (8, 0) } else { (10, 0) };
    let mut i = st; let mut v: u128 = 0;
    for c in s[st..].bytes() {
        let d = match radix {
            16 => (c as char).to_digit(16),
            2 => if c == b'0' || c == b'1' { Some((c - b'0') as u32) } else { None },
            8 => if (b'0'..=b'7').contains(&c) { Some((c - b'0') as u32) } else { None },
            _ => if c.is_ascii_digit() { Some((c - b'0') as u32) } else { None },
        };
        match d { Some(x) => { v = v * radix as u128 + x as u128; i += 1; }, None => break }
    }
    if i != s.len() || i == st { return None; }
    if v > u64::MAX as u128 { return None; }   // C 的 errno=ERANGE
    Some(if neg { (v as u64).wrapping_neg() } else { v as u64 })
}

/// 复刻 C printf `%g` (默认精度 6): 用于错误文本里的浮点立即数。
pub(crate) fn c_g(v: f64) -> String {
    if v.is_nan() { return "nan".to_string(); }
    if v.is_infinite() { return (if v < 0.0 { "-inf" } else { "inf" }).to_string(); }
    if v == 0.0 { return (if v.is_sign_negative() { "-0" } else { "0" }).to_string(); }
    // 先按 6 位有效数字的科学计数法取指数 (与 C 的舍入同为 nearest-even)
    let sci = format!("{:.5e}", v);            // 例如 "1.88467e19"
    let epi = sci.find('e').unwrap();
    let x: i32 = sci[epi+1..].parse().unwrap();
    let trim0 = |s: String| -> String {
        if let Some(p) = s.find('.') {
            let t = s[..s.len()].trim_end_matches('0').trim_end_matches('.');
            let _ = p;
            if t.is_empty() { "0".to_string() } else { t.to_string() }
        } else { s }
    };
    if x < -4 || x >= 6 {
        let mant = trim0(sci[..epi].to_string());
        let sign = if x < 0 { '-' } else { '+' };
        format!("{}e{}{:02}", mant, sign, x.abs())
    } else {
        let prec = (5 - x) as usize;
        trim0(format!("{:.*}", prec, v))
    }
}

/// 第九片决策: rc=1 表示交回 C 前置链。
pub(crate) fn decide9(mn: &str, rest: &str) -> (i32, Vec<u32>, String) {
    let is_movi = mn == "movi"; let is_mvni = mn == "mvni";
    let is_orr = mn == "orr"; let is_bic = mn == "bic";
    let is_fmov = mn == "fmov";
    if !is_movi && !is_mvni && !is_orr && !is_bic && !is_fmov {
        return (1, vec![], String::new());
    }
    let tok = strtok4(rest);
    let n = tok.len();
    if n < 2 { return (1, vec![], String::new()); }
    if tok[0].contains('[') { return (1, vec![], String::new()); }
    let is_dreg = tok[0].starts_with('d');
    if !tok[0].starts_with('v') && !(is_movi && is_dreg) {
        return (1, vec![], String::new());
    }
    if !tok[1].starts_with('#') {
        if is_orr || is_bic { return (1, vec![], String::new()); }
        return bad(format!("{}: 需要 #立即数", mn));
    }
    if n > 3 { return bad(format!("{}: 操作数过多", mn)); }
    // vN.T / dN -> (Rd, arr)
    let (rd, arr) = if tok[0].starts_with('v') {
        let dot = match tok[0].find('.') {
            Some(x) => x,
            None => return bad(format!("{}: 向量寄存器需要排列 vN.T", mn)),
        };
        let q = &tok[0][1..dot];
        let v = match q.parse::<u64>() { Ok(x) if x <= 31 => x,
                                        _ => return bad(format!("{}: bad V register", mn)) };
        // C: snprintf(arr, sizeof(arr)=8, "%s", dot+1) -> 截断到 7 字节
        let mut a = tok[0][dot+1..].as_bytes().to_vec();
        a.truncate(7);
        (v as u32, String::from_utf8_lossy(&a).into_owned())
    } else {
        let q = &tok[0][1..];
        let v = match q.parse::<u64>() { Ok(x) if x <= 31 => x,
                                        _ => return bad(format!("{}: bad D register", mn)) };
        (v as u32, "2d".to_string())
    };
    // lsl / msl 移位
    let (mut sh, mut msl, mut has_sh) = (0u32, 0u32, false);
    if n == 3 {
        let p = &tok[2];
        if p.len() >= 3 && (p[..3].eq_ignore_ascii_case("lsl")) {
            let q = trim(&p[3..]);
            if !q.starts_with('#') { return bad(format!("{}: lsl 需要 #移位量", mn)); }
            let s = parse_c_ulong(&q[1..]);
            match s { Some(x) if x <= 24 && x % 8 == 0 => sh = x as u32,
                      _ => return bad(format!("{}: lsl 移位量应为 0/8/16/24", mn)) }
            has_sh = true;
        } else if p.len() >= 3 && (p[..3].eq_ignore_ascii_case("msl")) {
            let q = trim(&p[3..]);
            if !q.starts_with('#') { return bad(format!("{}: msl 需要 #移位量", mn)); }
            let s = parse_c_ulong(&q[1..]);
            match s { Some(x) if x == 8 || x == 16 => msl = x as u32,
                      _ => return bad(format!("{}: msl 移位量应为 8/16", mn)) }
            has_sh = true;
        } else { return bad(format!("{}: 只支持 lsl/msl 移位", mn)); }
    }
    let (q, op, cmode, o2, imm8) = if is_fmov {
        if has_sh { return bad("fmov (vector, immediate): 不支持 lsl/msl".to_string()); }
        let v = match sf_fpimm(&tok[1]) {
            Some(x) => x,
            None => return bad(format!("fmov: 非法浮点立即数 '{}'", tok[1])),
        };
        let (q, op, cmode, o2, esz) = match arr.as_str() {
            "2s" => (0, 0, 15, 0, 32),
            "4s" => (1, 0, 15, 0, 32),
            "2d" => (1, 1, 15, 0, 64),
            "4h" => (0, 0, 15, 1, 16),
            "8h" => (1, 0, 15, 1, 16),
            _ => return bad("fmov (vector, immediate): 排列应为 2s/4s/2d/4h/8h".to_string()),
        };
        let imm8 = match sf_imm8(v, esz) {
            Some(x) => x,
            None => return bad(format!("fmov: #{} 不是可编码的 {} 立即数", c_g(v),
                                       if esz == 64 { "double" } else if esz == 32 { "float" } else { "half" })),
        };
        (q, op, cmode, o2, imm8)
    } else if arr == "2d" || is_dreg {
        if !is_movi || has_sh { return bad(format!("{}: 2d 位模式变体只支持 movi", mn)); }
        let v = match strtoull0(&tok[1][1..]) {
            Some(x) => x,
            None => return bad(format!("movi: 非法 64 位位模式 '{}'", tok[1])),
        };
        let q = if arr == "2d" && tok[0].starts_with('v') { 1 } else { 0 };
        let op = 1; let cmode = 14; let o2 = 0;
        let mut bits = 0u32;
        for i in 0..8 {
            let b = (v >> (i*8)) & 0xFF;
            if b != 0 && b != 0xFF {
                return bad("movi: 64 位位模式每字节须为 00 或 FF".to_string());
            }
            if b == 0xFF { bits |= 1 << i; }
        }
        let imm8 = bits;
        let mut chk = 0u64;
        for i in 0..8 { if (imm8 >> i) & 1 != 0 { chk |= 0xFFu64 << (i*8); } }
        if chk != v { return bad("movi: 64 位位模式与 AdvSIMDExpandImm 不符".to_string()); }
        (q, op, cmode, o2, imm8)
    } else {
        let v = match strtoull0(&tok[1][1..]) {
            Some(x) if x <= 255 => x,
            _ => return bad(format!("{}: 立即数应为 #0..255", mn)),
        };
        let imm8 = v as u32;
        let (q, cmode) = match arr.as_str() {
            "2s" | "4s" => {
                let q = if arr == "4s" { 1 } else { 0 };
                let cmode = if msl != 0 {
                    if !is_movi && !is_mvni { return bad(format!("{}: msl 只支持 movi/mvni", mn)); }
                    if msl == 16 { 13 } else { 12 }
                } else {
                    let mut c = (sh / 8) * 2;
                    if is_orr || is_bic { c |= 1; }
                    c
                };
                (q, cmode)
            }
            "4h" | "8h" => {
                let q = if arr == "8h" { 1 } else { 0 };
                if msl != 0 { return bad(format!("{}: 4h/8h 不支持 msl", mn)); }
                let mut c = 8 | (sh / 8) * 2;
                if is_orr || is_bic { c |= 1; }
                if sh > 8 { return bad(format!("{}: 4h/8h 的 lsl 只能 0/8", mn)); }
                (q, c)
            }
            "8b" | "16b" => {
                let q = if arr == "16b" { 1 } else { 0 };
                if !is_movi || has_sh { return bad(format!("{}: 8b/16b 只支持 movi 无移位", mn)); }
                (q, 14)
            }
            _ => return bad(format!("{}: 不支持的排列 '{}'", mn, arr)),
        };
        let op = if is_mvni || is_bic { 1 } else { 0 };
        let o2 = 0u32;
        (q, op, cmode, o2, imm8)
    };
    if o2 != 0 && cmode != 15 { return bad(format!("{}: o2=1 仅用于 FMOV(vector,imm) H", mn)); }
    if cmode == 15 && o2 == 0 && op != 0 && q == 0 {
        return bad(format!("{}: FMOV D 需 Q=1 (官方)", mn));
    }
    if cmode == 14 && op != 0 && tok[0].starts_with('v') && arr != "2d" {
        return bad(format!("{}: cmode=1110/op=1 只支持 2d 位模式", mn));
    }
    hit(encw(&[q as u64, op as u64, cmode as u64, o2 as u64, imm8 as u64, rd as u64]))
}

/// C ABI: SIMD/FP 前置组第九片决策。
/// # Safety
/// mn/rest 为 NUL 结尾 C 字符串; out 指向单个 UkRsInstrOut。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_asm_vprefix9(
    mn: *const c_char, rest: *const c_char, out: *mut UkRsInstrOut,
) -> c_int {
    catch_unwind(|| {
        if mn.is_null() || rest.is_null() || out.is_null() { return -99; }
        let m = match CStr::from_ptr(mn).to_str() { Ok(x) => x, Err(_) => return -99 };
        let r = match CStr::from_ptr(rest).to_str() { Ok(x) => x, Err(_) => return -99 };
        let (rc, ws, e) = decide9(m, r);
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
    fn movi_ok() { assert_eq!(decide9("movi","v0.8b, #0xff").0, 0); }
    #[test]
    fn fmov_ok() { assert_eq!(decide9("fmov","v0.2s, #1.0").0, 0); }
    #[test]
    fn imm8_half() { assert!(sf_imm8(1.0, 16).is_some()); }
    #[test]
    fn miss() { assert_eq!(decide9("add","x0, x1, x2").0, 1); }
}
