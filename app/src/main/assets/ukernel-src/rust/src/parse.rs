//! 阶段 2 第三步: AArch64 汇编器「前端解析工具集」搬进 Rust。
//!
//! `src/uk_arm64_asm.c` 的 7 个状态相关度最低的解析函数:
//! `parse_num` / `parse_reg` / `parse_shift` / `parse_extend` /
//! `cond_code` / `parse_expr` / `rel_off`, 统一 FFI `uk_rs_asm_parse`。
//! C 侧在 `UK_WITH_RUST_UKP` 下转发到本模块, 保留 `*_c` 作纯 C 裁判;
//! 符号表/常量与 pass/pos 通过平行数组显式传入, 不跨 FFI 共享 as_t。
//!
//! 独立裁判: `tools/rust_parse_diff.py` 用 C 版 `*_c`、Rust FFI 与独立
//! Python 解析模型三份无共享实现逐条对拍文本/数值/错误文本。

use std::ffi::{c_char, c_int, CStr};
use std::panic::catch_unwind;

fn is_space(c: u8) -> bool { matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') }
pub(crate) fn trim(b: &[u8]) -> &[u8] {
    let mut a = 0; let mut z = b.len();
    while a < z && is_space(b[a]) { a += 1; }
    while z > a && is_space(b[z - 1]) { z -= 1; }
    &b[a..z]
}
pub(crate) fn skipws(b: &[u8]) -> &[u8] {
    let mut a = 0;
    while a < b.len() && is_space(b[a]) { a += 1; }
    &b[a..]
}

/// 对齐 C 的 strtoull(s, &end, 0): 0x/0 前缀、+/-、不允许尾随字符、
/// 溢出 ERANGE 拒绝 (第二阶段)。
pub(crate) fn parse_num(s: &[u8]) -> Option<u64> {
    let mut i = 0;
    let mut neg = false;
    // 外层符号 (C 的 parse_num 自己剥一个), 内层符号由 strtoull 处理
    if i < s.len() && (s[i] == b'-' || s[i] == b'+') { neg = s[i] == b'-'; i += 1; }
    let mut inner_neg = false;
    if i < s.len() && (s[i] == b'-' || s[i] == b'+') { inner_neg = s[i] == b'-'; i += 1; }
    let st = i;
    let radix: u64 = if i + 1 < s.len() && s[i] == b'0' && (s[i+1] == b'x' || s[i+1] == b'X') {
        i += 2; 16
    } else if i < s.len() && s[i] == b'0' { 8 } else { 10 };
    let ds = i;
    while i < s.len() {
        let c = s[i];
        let ok = match radix {
            16 => c.is_ascii_hexdigit(),
            8 => (b'0'..=b'7').contains(&c),
            _ => c.is_ascii_digit(),
        };
        if !ok { break; }
        i += 1;
    }
    // strtoull("0",...) 对 radix=8 时 '0' 本身算一位数字
    if i == ds {
        if radix == 8 && st < s.len() && s[st] == b'0' { return Some(0); }
        return None;
    }
    if i != s.len() { return None; }   // *end 必须为 0
    let d = &s[ds..i];
    let mut v: u128 = 0;
    for &c in d {
        let x = match c { b'0'..=b'9' => (c - b'0') as u128,
                          b'a'..=b'f' => (c - b'a' + 10) as u128,
                          b'A'..=b'F' => (c - b'A' + 10) as u128, _ => return None };
        v = v * radix as u128 + x;
        if v > u64::MAX as u128 { return None; }  /* 第二阶段: ERANGE 拒绝, 不饱和 */
    }
    let mut v = v as u64;
    if inner_neg { v = v.wrapping_neg(); }   // strtoull 的前导负号
    Some(if neg { v.wrapping_neg() } else { v })
}

pub struct Sym<'a> { pub name: &'a str, pub val: u64 }

pub fn parse_reg(s: &[u8]) -> Option<(u32, i32, i32)> {
    // 对齐 C 的 snprintf(b,32,"%s",s): 截断到 31 字节再 trim
    let p = trim(&s[..s.len().min(31)]);
    if p.is_empty() { return None; }
    if p[0] == b'x' || p[0] == b'w' {
        let is64 = p[0] == b'x';
        let q = &p[1..];
        if q == b"zr" { return Some((31, 0, is64 as i32)); }
        if q == b"r" { return Some((30, 0, is64 as i32)); }
        let mut v: u32 = 0; let mut any = false;
        for &c in q {
            if !c.is_ascii_digit() { return None; }
            any = true;
            v = (v * 10 + (c - b'0') as u32).min(31);
        }
        if !any || v > 30 { return None; }
        return Some((v, 0, is64 as i32));
    }
    if p == b"sp" { return Some((31, 1, 1)); }
    if p == b"lr" { return Some((30, 0, 1)); }
    None
}

pub fn parse_shift(s: &[u8]) -> Option<(u32, u32)> {
    // 对齐 C 的 snprintf(b,64,"%s",s): 截断到 63 字节再 trim
    let p = trim(&s[..s.len().min(63)]);
    let t = if p.starts_with(b"lsl") { 0 } else if p.starts_with(b"lsr") { 1 }
            else if p.starts_with(b"asr") { 2 } else if p.starts_with(b"ror") { 3 }
            else { return None };
    let q = skipws(&p[3..]);
    if q.first() != Some(&b'#') { return None; }
    parse_num(&q[1..]).map(|v| (t, v as u32))
}

pub fn parse_extend(s: &[u8]) -> Option<(u32, u32)> {
    // 对齐 C 的 snprintf(b,64,"%s",s): 截断到 63 字节再 trim
    let p = trim(&s[..s.len().min(63)]);
    const NM: [&[u8]; 8] = [b"uxtb",b"uxth",b"uxtw",b"uxtx",b"sxtb",b"sxth",b"sxtw",b"sxtx"];
    for (i, n) in NM.iter().enumerate() {
        if p.starts_with(n) {
            let q = skipws(&p[4..]);
            let amt = if q.first() == Some(&b'#') {
                match parse_num(&q[1..]) { Some(v) => v as u32, None => return None }
            } else { 0 };
            return Some((i as u32, amt));
        }
    }
    None
}

pub fn cond_code(s: &[u8]) -> i32 {
    const N: [&[u8]; 16] = [b"eq",b"ne",b"cs",b"cc",b"mi",b"pl",b"vs",b"vc",
                            b"hi",b"ls",b"ge",b"lt",b"gt",b"le",b"al",b"nv"];
    for (i, n) in N.iter().enumerate() { if s == *n { return i as i32; } }
    if s == b"hs" { return 2; }
    if s == b"lo" { return 3; }
    -1
}

/// 对齐 C 的 parse_expr: `#`/空白、buf[160] 截断、A-B 拆分、数字/符号、
/// pass1 未知符号兜底为 0。syms 为 (name, is_const?val:addr) 平行表。
pub fn parse_expr(s0: &str, syms: &[Sym], pass: i32) -> Option<u64> {
    let mut s = s0;
    if s.starts_with('#') { s = &s[1..]; }
    let s = String::from_utf8_lossy(skipws(s.as_bytes())).into_owned();
    // snprintf(buf,160,"%s",s): 截断到 159 字节
    let mut buf = s.as_bytes().to_vec();
    buf.truncate(159);
    // 去掉尾部空白
    while buf.last().map_or(false, |c| is_space(*c)) { buf.pop(); }
    // C 的 strchr(buf+1,'-'), 且 buf[0]=='-' 时不拆
    let minus = if buf.first() == Some(&b'-') { None }
                else { buf.iter().skip(1).position(|&c| c == b'-').map(|i| i + 1) };
    if let Some(mi) = minus {
        let rhs = skipws(&buf[mi+1..]).to_vec();
        let lhs = trim(&buf[..mi]).to_vec();
        let a = parse_expr(&String::from_utf8_lossy(&lhs), syms, pass)?;
        let b = parse_expr(&String::from_utf8_lossy(&rhs), syms, pass)?;
        return Some(a.wrapping_sub(b));
    }
    if let Some(v) = parse_num(&buf) { return Some(v); }
    let name = trim(&buf);
    for q in syms { if q.name.as_bytes() == name { return Some(q.val); } }
    if pass == 1 { return Some(0); }
    None
}

pub fn rel_off(t: &str, syms: &[Sym], pass: i32, pos: u64) -> Result<i64, String> {
    match parse_expr(t, syms, pass) {
        Some(v) => Ok((v as i64).wrapping_sub(pos as i64)),
        None => Err(format!("unknown label '{}'", t)),
    }
}

/// C ABI 统一解析入口。
/// kind: 0=parse_num 1=parse_reg 2=parse_shift 3=parse_extend 4=cond_code
///       5=parse_expr 6=rel_off
/// out[0]=返回码 (cond_code 时为返回值本身, 可为 -1), out[1..] 为输出参数。
/// sym_names/sym_vals 为平行数组, 长度 nsym; pass/pos 供 parse_expr/rel_off。
///
/// # Safety
/// s 为 NUL 结尾 C 字符串; out 指向 nout 个 u64; sym_names 指向 nsym 个
/// NUL 结尾 C 字符串指针; sym_vals 指向 nsym 个 u64; err 指向 cap 字节。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_asm_parse(
    kind: u32, s: *const c_char, out: *mut u64, nout: usize,
    sym_names: *const *const c_char, sym_vals: *const u64, nsym: usize,
    pass: i32, pos: u64, err: *mut c_char, cap: usize,
) -> c_int {
    catch_unwind(|| {
        if s.is_null() || out.is_null() || nout < 2 { return -1; }
        let text = match CStr::from_ptr(s).to_str() { Ok(x) => x, Err(_) => return -1 };
        let argv = unsafe { std::slice::from_raw_parts(out, nout) };
        let mut o = vec![0u64; nout];
        let mut syms: Vec<Sym> = Vec::with_capacity(nsym);
        if nsym > 0 && !sym_names.is_null() && !sym_vals.is_null() {
            let ns = unsafe { std::slice::from_raw_parts(sym_names, nsym) };
            let vs = unsafe { std::slice::from_raw_parts(sym_vals, nsym) };
            for i in 0..nsym {
                if ns[i].is_null() { continue; }
                if let Ok(n) = CStr::from_ptr(ns[i]).to_str() {
                    syms.push(Sym { name: n, val: vs[i] });
                }
            }
        }
        let b = text.as_bytes();
        match kind {
            0 => { if let Some(v) = parse_num(b) { o[0]=1; o[1]=v; } }
            1 => { if let Some((n,sp,i64_)) = parse_reg(b) {
                     o[0]=1; o[1]=n as u64; o[2]=sp as u64; o[3]=i64_ as u64; } }
            2 => { if let Some((t,a)) = parse_shift(b) { o[0]=1; o[1]=t as u64; o[2]=a as u64; } }
            3 => { if let Some((t,a)) = parse_extend(b) { o[0]=1; o[1]=t as u64; o[2]=a as u64; } }
            4 => { o[0] = cond_code(b) as i64 as u64; }
            5 => { if let Some(v) = parse_expr(text, &syms, pass) { o[0]=1; o[1]=v; } }
            6 => {
                match rel_off(text, &syms, pass, pos) {
                    Ok(off) => { o[0]=0; o[1]=off as i64 as u64; }
                    Err(e) => {
                        o[0] = 1;   // -1 (C 侧包装会转 -1)
                        if !err.is_null() && cap > 0 {
                            let z = e.as_bytes(); let k = z.len().min(cap-1);
                            unsafe {
                                std::ptr::copy_nonoverlapping(z.as_ptr(), err as *mut u8, k);
                                *err.add(k) = 0;
                            }
                        }
                    }
                }
            }
            _ => { return -1; }
        }
        unsafe { std::ptr::copy_nonoverlapping(o.as_ptr(), out, nout); }
        let _ = argv;
        0
    }).unwrap_or(-1)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nums() {
        assert_eq!(parse_num(b"0x2a"), Some(42));
        assert_eq!(parse_num(b"010"), Some(8));
        assert_eq!(parse_num(b"-3"), Some(u64::MAX-2));
        assert_eq!(parse_num(b"12x"), None);
        assert_eq!(parse_num(b"0"), Some(0));
    }
    #[test]
    fn regs() {
        assert_eq!(parse_reg(b" xzr "), Some((31,0,1)));
        assert_eq!(parse_reg(b"w30"), Some((30,0,0)));
        assert_eq!(parse_reg(b"sp"), Some((31,1,1)));
        assert_eq!(parse_reg(b"x31"), None);
    }
    #[test]
    fn expr() {
        assert_eq!(parse_expr("# 0x2a", &[], 1), Some(42));
        assert_eq!(parse_expr("7-2", &[], 1), Some(5));
        assert_eq!(parse_expr("foo", &[], 1), Some(0));
        assert_eq!(parse_expr("foo", &[], 2), None);
    }
    #[test]
    fn cond() { assert_eq!(cond_code(b"hs"), 2); assert_eq!(cond_code(b"zz"), -1); }
}
