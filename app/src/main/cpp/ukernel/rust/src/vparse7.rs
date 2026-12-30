//! 阶段 2 第十七步: SIMD/FP 前置组第七片 (sve/sme) 走 Rust。
//!
//! 把 `asm_sve` (PTRUE/PTRUES/WHILE*/谓词 ADD/SUB/LD1B/ST1B) 与
//! `asm_sme` (SMSTART/SMSTOP/ZERO/MOVA/MOPA/ZA tile LD1B/ST1B) 两组
//! 的解析与决策搬进 Rust, **直接产出指令字** (不依赖 enc2 编码内核)。
//! 10 个辅助 (`sve_split`/`sve_preg`/`sve_zreg`/`sve_gpr`/`sve_addr`/
//! `sve_pattern`/`sme_tsz`/`sme_tile`/`sme_preg`/`a64_sve_pred_count`)
//! 逐条复刻; `sve_pattern` 的 17 项表与 pred_count 规则由脚本从 C 源
//! 确定性生成, 与汇编/反汇编/解释器共用同一份官方定义。
//! C 包装 `asm_vprefix7_wrap` 只剩 `emit32`。
//!
//! 三份无共享实现:
//!   - C:      `asm_sve_c` / `asm_sme_c` 真实发射
//!   - Rust:   `uk_rs_asm_vprefix7`
//!   - Python: `tools/rust_vprefix7_diff.py` 从 C 源独立解析表 + 决策模型

use std::ffi::{c_char, c_int, CStr};
use std::panic::catch_unwind;

use crate::instr::UkRsInstrOut;
use crate::parse::{parse_num, skipws};
use crate::vparse::{bad, hit};

fn w32(v: u64) -> u32 { (v & 0xFFFF_FFFFu64) as u32 }
fn trim(b: &[u8]) -> &[u8] {
    const WS: &[u8] = b" \t\n\x0b\x0c\r";
    let mut a = 0; let mut z = b.len();
    while a < z && WS.contains(&b[a]) { a += 1; }
    while z > a && WS.contains(&b[z-1]) { z -= 1; }
    &b[a..z]
}
fn str_from(b: &[u8]) -> String { String::from_utf8_lossy(b).into_owned() }

/// C strtoul(s,&e,base) 的**前缀**语义: 不要求消费到结尾, 返回 (值, 消费长度)。
fn strtoul_prefix(s: &[u8], base: u32) -> Option<(u64, usize)> {
    let mut i = 0;
    while i < s.len() && (b" \t\n\x0b\x0c\r".contains(&s[i])) { i += 1; }
    let mut neg = false;
    if i < s.len() && (s[i] == b'+' || s[i] == b'-') { neg = s[i] == b'-'; i += 1; }
    let radix: u64 = if base == 0 {
        if i + 1 < s.len() && s[i] == b'0' && (s[i+1] == b'x' || s[i+1] == b'X') { i += 2; 16 }
        else if i + 1 < s.len() && s[i] == b'0' && (s[i+1] == b'b' || s[i+1] == b'B') { i += 2; 2 } // decode phase99
        else if i < s.len() && s[i] == b'0' { 8 } else { 10 }
    } else { base as u64 };
    let ds = i;
    while i < s.len() {
        let c = s[i];
        let ok = match radix {
            16 => c.is_ascii_hexdigit(),
            2 => c == b'0' || c == b'1',
            8 => (b'0'..=b'7').contains(&c),
            _ => c.is_ascii_digit(),
        };
        if !ok { break; }
        i += 1;
    }
    if i == ds {
        if radix == 8 && ds < s.len() && s[ds] == b'0' { return Some((0, ds + 1)); }
        if radix == 2 { return Some((0, ds - 1)); } // decode phase99: 0b 无位只消费 0
        return None;
    }
    let mut v: u128 = 0;
    for &c in &s[ds..i] {
        let x = match c { b'0'..=b'9' => (c-b'0') as u128,
                          b'a'..=b'f' => (c-b'a'+10) as u128,
                          b'A'..=b'F' => (c-b'A'+10) as u128, _ => return None };
        v = v * radix as u128 + x;
        if v > u64::MAX as u128 { return None; }  /* 第二阶段: ERANGE 拒绝, 不饱和 */
    }
    let mut v = v as u64;
    if neg { v = v.wrapping_neg(); }
    Some((v, i))
}
fn strtoul10(s: &[u8]) -> Option<(u64, usize)> { strtoul_prefix(s, 10) }

/// sve_split: 按 depth==0 的逗号切分, 末尾 NUL 也产生一个 token, 最多 max 个。
fn sve_split(s: &[u8], max: usize) -> Vec<Vec<u8>> {
    let mut work = s.to_vec(); work.push(0);
    let len = work.len();
    let mut depth = 0i32;
    for i in 0..len {
        let c = work[i];
        if c == b'{' || c == b'[' { depth += 1; }
        else if c == b'}' || c == b']' { depth -= 1; }
        else if c == b',' && depth == 0 { work[i] = 0; }
    }
    let mut out = Vec::new(); let mut start = 0usize;
    for i in 0..len {
        if work[i] == 0 {
            if out.len() < max { out.push(trim(&work[start..i]).to_vec()); }
            start = i + 1;
        }
    }
    out
}

/// zN.<T> / {zN.<T>} -> (n, sz); B=0 H=1 S=2 D=3。
fn sve_zreg(s: &[u8]) -> Option<(u32, u32)> {
    let mut p = 0usize;
    while p < s.len() && (s[p] == b'{' || s[p] == b' ') { p += 1; }
    if p >= s.len() || (s[p] != b'z' && s[p] != b'Z') { return None; }
    let (v, e) = strtoul10(&s[p+1..])?;
    if e == 0 || v > 31 { return None; }
    let q = p + 1 + e;
    let dot = s[q..].iter().position(|&c| c == b'.').map(|x| q + x)?;
    let c = *s.get(dot+1)?;
    let sz = match c { b'b'|b'B' => 0, b'h'|b'H' => 1, b's'|b'S' => 2, b'd'|b'D' => 3, _ => 4 };
    let tail = &s[dot+2..];
    if sz > 3 || (!tail.is_empty() && !(tail == b"}")) { return None; }
    Some((v as u32, sz))
}
/// pN / pN.T / pN/m / pN/z -> (n, sz, suf); suf 0=无 1=/m 2=/z 3=.T。
fn sve_preg(s: &[u8]) -> Option<(u32, u32, u32)> {
    if s.is_empty() || (s[0] != b'p' && s[0] != b'P') { return None; }
    let (v, e) = strtoul10(&s[1..])?;
    if e == 0 || v > 15 { return None; }
    let r = &s[1+e..];
    if r.is_empty() { return Some((v as u32, 0, 0)); }
    if r.len() == 2 && r[0] == b'/' && (r[1] == b'm' || r[1] == b'z') {
        return Some((v as u32, 0, if r[1] == b'm' { 1 } else { 2 }));
    }
    if r[0] == b'.' {
        let c = *r.get(1)?;
        let sz = match c { b'b'|b'B' => 0, b'h'|b'H' => 1, b's'|b'S' => 2, b'd'|b'D' => 3, _ => 4 };
        if sz > 3 || r.len() != 2 { return None; }
        return Some((v as u32, sz, 3));
    }
    None
}
/// xN/wN/xzr/wzr/sp -> (n, sf)。
fn sve_gpr(s0: &[u8]) -> Option<(u32, u32)> {
    let p = skipws(s0);
    if p == b"xzr" { return Some((31,1)); }
    if p == b"wzr" { return Some((31,0)); }
    if p == b"sp" { return Some((31,1)); }
    let sf = match p.first()? { b'x'|b'X' => 1, b'w'|b'W' => 0, _ => return None };
    let (v, e) = strtoul10(&p[1..])?;
    if e == 0 || v > 31 || 1+e != p.len() { return None; }
    Some((v as u32, sf))
}

fn pattern_table() -> &'static [(&'static str, u32)] { &[
    ("pow2",0),("vl1",1),("vl2",2),("vl3",3),("vl4",4),("vl5",5),("vl6",6),
    ("vl7",7),("vl8",8),("vl16",9),("vl32",10),("vl64",11),("vl128",12),
    ("vl256",13),("mul4",29),("mul3",30),("all",31),
] }
fn sve_pattern(s: &[u8]) -> Option<u32> {
    let p = skipws(s);
    let ps = str_from(p);
    if let Some(x) = pattern_table().iter().find(|x| x.0 == ps) { return Some(x.1); }
    if p.first() == Some(&b'#') {
        let v = parse_num(&p[1..])?;
        if v <= 31 { return Some(v as u32); }
    }
    None
}
/// a64_sve_pred_count: 非 0 表示已建模 (14..28 未建模, 明确拒绝)。
fn pred_count(pat: u32) -> u32 {
    if pat == 0 { return 1; }
    if pat <= 8 { return 1; }
    if pat <= 13 { return 1; }
    if pat == 29 || pat == 30 { return 2; }
    if pat == 31 { return 3; }
    0
}
fn strncasecmp_p(a: &[u8], b: &[u8], n: usize) -> bool {
    for i in 0..n {
        let mut x = *a.get(i).unwrap_or(&0);
        let mut y = *b.get(i).unwrap_or(&0);
        if (b'A'..=b'Z').contains(&x) { x += 32; }
        if (b'A'..=b'Z').contains(&y) { y += 32; }
        if x != y { return false; }
        if x == 0 { return true; }
    }
    true
}
/// [xN] / [xN, #imm, mul vl] / [sp, #imm, mul vl] -> (rn, imm4, sf)。
fn sve_addr(s: &[u8]) -> Option<(u32, i32, u32)> {
    let n = s.len();
    if n < 3 || n >= 256 || s[0] != b'[' || s[n-1] != b']' { return None; }
    let mut b = s[1..n-1].to_vec();
    let q0 = b.iter().position(|&c| c == b',');
    let mut q: Option<Vec<u8>> = None;
    if let Some(k) = q0 {
        q = Some(skipws(&b[k+1..]).to_vec());
        b.truncate(k);
    }
    let (rn, _sf0) = sve_gpr(&b)?;
    let sf = 1u32;
    let mut imm4 = 0i32;
    if let Some(qv) = q {
        if qv.first() != Some(&b'#') { return None; }
        let (v, e) = strtoul_prefix(&qv[1..], 0)?;
        if e == 0 { return None; }
        let tail = skipws(&qv[1+e..]);
        if !tail.is_empty() {
            if tail[0] != b',' { return None; }
            if !strncasecmp_p(skipws(&tail[1..]), b"mul vl", 6) { return None; }
        }
        if v > 7 && v < 0xFFFF_FFFF_FFFF_FFF8u64 { return None; }
        imm4 = ((v as i64) as i32) & 15;
    }
    Some((rn, imm4, sf))
}
fn sme_tsz(s: &[u8]) -> Option<u32> {
    match s { b"b" => Some(0), b"h" => Some(1), b"s" => Some(2), b"d" => Some(3), _ => None }
}
/// za<T>h.b[w12, #1] / {za<T>v.s[w14, 3]} -> (V, sz, Rs, imm, tile)。
fn sme_tile(s: &[u8]) -> Option<(u32, u32, u32, u32, u32)> {
    let mut buf = s.to_vec(); buf.truncate(127);
    let mut p = 0usize;
    while p < buf.len() && (buf[p] == b'{' || buf[p] == b' ') { p += 1; }
    let t = &buf[p..];
    if t.len() < 3 || &t[..2] != b"za" { return None; }
    let (tl, e) = strtoul10(&t[2..])?;
    let q = 2 + e;
    let v = if t.get(q) == Some(&b'h') { 0 } else if t.get(q) == Some(&b'v') { 1 } else { return None };
    if t.get(q+1) != Some(&b'.') { return None; }
    let sz = sme_tsz(&[t.get(q+2).copied().unwrap_or(0)])?;
    if tl >= (1u64 << sz) { return None; }
    let br = t.iter().position(|&c| c == b'[')?;
    if t.get(br+1) != Some(&b'w') { return None; }
    let (r, e2) = strtoul10(&t[br+2..])?;
    if r < 12 || r > 15 { return None; }
    let mut k = br + 2 + e2;
    if t.get(k) != Some(&b',') { return None; }
    k += 1;
    while k < t.len() && (t[k] == b' ' || t[k] == b'#') { k += 1; }
    let (imm, _e3) = strtoul10(&t[k..])?;
    if imm >= (16u64 >> sz) { return None; }
    Some((v, sz, (r - 12) as u32, imm as u32, tl as u32))
}
/// sve_imm: '#' + strtol(.,0) 且须消费到结尾。
fn sve_imm(s: &[u8]) -> Option<i64> {
    if s.first() != Some(&b'#') { return None; }
    let (v, e) = strtoul_prefix(&s[1..], 0)?;
    if e == 0 || 1 + e != s.len() { return None; }
    Some(v as i64)
}
fn sme_preg(s: &[u8], suf: &[u8]) -> Option<u32> {
    if s.first() != Some(&b'p') { return None; }
    let (v, e) = strtoul10(&s[1..])?;
    if v > 7 { return None; }
    if &s[1+e..] != suf { return None; }
    Some(v as u32)
}

fn bad_op(mn: &str) -> (i32, Vec<u32>, String) {
    bad(format!("{}: 非法 SVE 操作数 (固定 VL=128 教学子集)", mn))
}
fn bad_sme(mn: &str, rest: &str) -> (i32, Vec<u32>, String) {
    bad(format!("{}: 无效 SME 语法: {}", mn, rest))
}

/// 第七片 2 组决策: rc=1 表示交回 C 前置链。
pub(crate) fn decide7(mn: &str, rest: &str) -> (i32, Vec<u32>, String) {
    /* ---- asm_sme (业务链在 asm_sve 之前; 第五阶段 B 扩展同步 C asm_sme_c) ---- */
    let mopa = ["fmopa","fmops","bfmopa","bfmops","smopa","smops","umopa","umops",
                "sumopa","sumops","usmopa","usmops"];
    let is_mopa = mopa.contains(&mn);
    let sme_mns = ["smstart","smstop","zero","mova","mov","addha","addva",
                   "rdsvl","addsvl","addspl","ld1b","st1b","ld1h","st1h",
                   "ld1w","st1w","ld1d","st1d"];
    /* 通用助记符仅 ZA 语法出现时接管 */
    let shared_no_za = (mn == "mov" || mn.starts_with("ld1") || mn.starts_with("st1"))
        && !rest.contains("za");
    if (sme_mns.contains(&mn) || is_mopa) && !shared_no_za {
        let mut work = rest.as_bytes().to_vec(); work.truncate(2047);
        let t = sve_split(&work, 8);
        let n = t.len();
        let g = |k: usize| -> Vec<u8> { t.get(k).cloned().unwrap_or_default() };
        if mn == "smstart" || mn == "smstop" {
            let start = if mn == "smstart" { 1u64 } else { 0 };
            let k2 = if n == 0 || (n == 1 && g(0).is_empty()) { 6 + start }
                     else if n == 1 && g(0) == b"sm" { 2 + start }
                     else if n == 1 && g(0) == b"za" { 4 + start }
                     else { return bad_sme(mn, rest); };
            return hit(Ok(vec![w32(0xD503407Fu64 | (k2 << 8))]));
        }
        if mn == "rdsvl" || mn == "addsvl" || mn == "addspl" {
            let is_rd = mn == "rdsvl";
            if n != if is_rd { 2 } else { 3 } { return bad_sme(mn, rest); }
            let (rd, sf) = match sve_gpr(&g(0)) { Some(x) => x, None => return bad_sme(mn, rest) };
            if sf != 1 { return bad_sme(mn, rest); }
            let mut rn = 31u32;
            if !is_rd {
                let (r, sf2) = match sve_gpr(&g(1)) { Some(x) => x, None => return bad_sme(mn, rest) };
                if sf2 != 1 { return bad_sme(mn, rest); }
                rn = r;
            }
            let imm = match sve_imm(&g(if is_rd { 1 } else { 2 })) {
                Some(x) if (-32..=31).contains(&x) => x,
                _ => return bad_sme(mn, rest),
            };
            let w = if is_rd {
                0x04BF5800u64 | (((imm as u64) & 63) << 5) | rd as u64
            } else {
                0x04205800u64 | (if mn == "addspl" { 1u64 << 22 } else { 0 }) |
                    ((rn as u64) << 16) | (((imm as u64) & 63) << 5) | rd as u64
            };
            return hit(Ok(vec![w32(w)]));
        }
        if mn == "zero" {
            if n != 1 { return bad_sme(mn, rest); }
            let mut name = g(0); name.truncate(63);
            let mut p = 0usize;
            while p < name.len() && name[p] == b'{' { p += 1; }
            if let Some(k) = name[p..].iter().position(|&c| c == b'}') { name.truncate(p+k); }
            let q = &name[p..];
            let imm8: u32;
            if q == b"za" || q == b"za0.b" { imm8 = 0xFF; }
            else if q.starts_with(b"za") {
                let (tile, e) = match strtoul10(&q[2..]) { Some(x) => x, None => return bad_sme(mn, rest) };
                let rem = &q[2+e..];
                if rem.first() != Some(&b'.') { return bad_sme(mn, rest); }
                let sz = match sme_tsz(&rem[1..]) { Some(x) => x, None => return bad_sme(mn, rest) };
                imm8 = if sz == 0 && tile == 0 { 0xFF }
                       else if sz == 1 && tile < 2 { (0x55u32) << tile }
                       else if sz == 2 && tile < 4 { (0x11u32) << tile }
                       else if sz == 3 && tile < 8 { 1u32 << tile }
                       else { return bad_sme(mn, rest); };
            } else { return bad_sme(mn, rest); }
            return hit(Ok(vec![w32(0xC0080000u64 | imm8 as u64)]));
        }
        if mn == "mova" || (mn == "mov" && rest.contains("za")) {
            if n != 3 { return bad_sme(mn, rest); }
            let d = if g(0).windows(2).any(|x| x == b"za") { 0u64 } else { 1 };
            let pg = match sme_preg(&g(1), b"/m") { Some(x) => x, None => return bad_sme(mn, rest) };
            let (zn, zsz, v, tsz, rs, imm, tile) = if d != 0 {
                let a = match sve_zreg(&g(0)) { Some(x) => x, None => return bad_sme(mn, rest) };
                let b = match sme_tile(&g(2)) { Some(x) => x, None => return bad_sme(mn, rest) };
                (a.0, a.1, b.0, b.1, b.2, b.3, b.4)
            } else {
                let b = match sme_tile(&g(0)) { Some(x) => x, None => return bad_sme(mn, rest) };
                let a = match sve_zreg(&g(2)) { Some(x) => x, None => return bad_sme(mn, rest) };
                (a.0, a.1, b.0, b.1, b.2, b.3, b.4)
            };
            let sz = tsz;
            if sz != zsz {
                return bad(format!("{}: SME MOVA 排列不一致", mn));
            }
            let field = ((tile << (4 - sz)) | imm) as u64;
            let low = if d != 0 { (field << 5) | zn as u64 } else { ((zn as u64) << 5) | field };
            let w = w32(0xC0000000u64 | ((sz as u64) << 22) | (d << 17) |
                        ((v as u64) << 15) | ((rs as u64) << 13) | ((pg as u64) << 10) | low);
            return hit(Ok(vec![w]));
        }
        if mn == "addha" || mn == "addva" {
            if n != 4 { return bad_sme(mn, rest); }
            let s0 = g(0);
            if !s0.starts_with(b"za") { return bad_sme(mn, rest); }
            let (tile, e) = match strtoul10(&s0[2..]) { Some(x) => x, None => return bad_sme(mn, rest) };
            let sz = if &s0[2+e..] == b".s" { 2u32 } else if &s0[2+e..] == b".d" { 3 }
                     else { return bad_sme(mn, rest); };
            if tile >= (1u64 << sz) { return bad_sme(mn, rest); }
            let pg = match sme_preg(&g(1), b"/m") { Some(x) => x, None => return bad_sme(mn, rest) };
            let pm = match sme_preg(&g(2), b"/m") { Some(x) => x, None => return bad_sme(mn, rest) };
            let (zn, zsz) = match sve_zreg(&g(3)) { Some(x) => x, None => return bad_sme(mn, rest) };
            if zsz != sz { return bad_sme(mn, rest); }
            let w = w32(0xC0100000u64 | ((sz as u64) << 22) |
                        (if mn == "addva" { 1u64 << 16 } else { 0 }) |
                        ((pm as u64) << 13) | ((pg as u64) << 10) |
                        ((zn as u64) << 5) | tile);
            return hit(Ok(vec![w]));
        }
        if is_mopa {
            if n != 5 { return bad_sme(mn, rest); }
            let s0 = g(0);
            if !s0.starts_with(b"za") { return bad_sme(mn, rest); }
            let (tile, e) = match strtoul10(&s0[2..]) { Some(x) => x, None => return bad_sme(mn, rest) };
            let sz = if &s0[2+e..] == b".s" { 2u32 } else if &s0[2+e..] == b".d" { 3 }
                     else { return bad_sme(mn, rest); };
            if tile >= (1u64 << sz) { return bad_sme(mn, rest); }
            let pg = match sme_preg(&g(1), b"/m") { Some(x) => x, None => return bad_sme(mn, rest) };
            let pm = match sme_preg(&g(2), b"/m") { Some(x) => x, None => return bad_sme(mn, rest) };
            let isfp = mn.starts_with('f') || mn.starts_with('b');
            let sub = mn.ends_with('s');
            let (zn, zsz) = match sve_zreg(&g(3)) { Some(x) => x, None => return bad_sme(mn, rest) };
            let op: u64;
            if isfp && mn.starts_with('b') {
                if sz != 2 || zsz != 1 { return bad_sme(mn, rest); } op = 12;
            } else if isfp {
                if zsz != sz { return bad_sme(mn, rest); } op = if sz == 2 { 4 } else { 6 };
            } else {
                let want = if sz == 2 { 0 } else { 1 };
                if zsz != want { return bad_sme(mn, rest); }
                op = if mn.starts_with("smop") { if sz == 2 { 4 } else { 6 } }
                     else if mn.starts_with("sumop") { if sz == 2 { 5 } else { 7 } }
                     else if mn.starts_with("usmop") { if sz == 2 { 12 } else { 14 } }
                     else if sz == 2 { 13 } else { 15 };
            }
            let (zm, zsz2) = match sve_zreg(&g(4)) { Some(x) => x, None => return bad_sme(mn, rest) };
            if isfp && mn.starts_with('b') {
                if zsz2 != 1 { return bad_sme(mn, rest); }
            } else if zsz2 != if isfp { sz } else if sz == 2 { 0 } else { 1 } {
                return bad_sme(mn, rest);
            }
            let w = w32((if isfp { 0x80000000u64 } else { 0xA0000000 }) | (op << 21) |
                        ((zm as u64) << 16) | ((pm as u64) << 13) | ((pg as u64) << 10) |
                        ((zn as u64) << 5) | (if sub { 0x10 } else { 0 }) | tile);
            return hit(Ok(vec![w]));
        }
        /* LD1/ST1 ZA tile slice (.b/.h/.w/.d) */
        {
            let l = mn.starts_with('l');
            let want = match mn.as_bytes()[3] { b'b' => 0u32, b'h' => 1, b'w' => 2, _ => 3 };
            if n != 3 { return bad_sme(mn, rest); }
            let (v, tsz, rs, imm, tile) = match sme_tile(&g(0)) {
                Some(x) => x, None => return bad_sme(mn, rest) };
            if tsz != want { return bad_sme(mn, rest); }
            let suf: &[u8] = if l { b"/z" } else { b"" };
            let pg = match sme_preg(&g(1), suf) { Some(x) => x, None => return bad_sme(mn, rest) };
            let p = g(2);
            if p.first() != Some(&b'[') || p.get(1) != Some(&b'x') { return bad_sme(mn, rest); }
            let (rn, e) = match strtoul10(&p[2..]) { Some(x) => x, None => return bad_sme(mn, rest) };
            if rn > 30 { return bad_sme(mn, rest); }
            let mut rm = 31u64; let mut e2 = 2 + e;
            if p.get(e2) == Some(&b',') {
                if tsz != 0 { return bad_sme(mn, rest); }
                e2 += 1;
                while p.get(e2) == Some(&b' ') { e2 += 1; }
                if p.get(e2) != Some(&b'x') { return bad_sme(mn, rest); }
                let (r, ee) = match strtoul10(&p[e2+1..]) { Some(x) => x, None => return bad_sme(mn, rest) };
                if r > 30 { return bad_sme(mn, rest); }
                rm = r; e2 = e2 + 1 + ee;
            }
            if p.get(e2) != Some(&b']') { return bad_sme(mn, rest); }
            let field = if tsz == 0 { imm } else { (tile << (4 - tsz)) | imm } as u64;
            let w = w32(0xE0000000u64 | ((tsz as u64) << 22) | if l { 0 } else { 1u64 << 21 } |
                        (rm << 16) | ((v as u64) << 15) | ((rs as u64) << 13) |
                        ((pg as u64) << 10) | (rn << 5) | field);
            return hit(Ok(vec![w]));
        }
    }
    /* ---- asm_sve (业务链在 asm_sme 之后) ---- */
    let sve_mns = ["ptrue","ptrues","whilelt","whilele","whilelo","whilels",
                   "add","sub","ld1b","st1b"];
    if sve_mns.contains(&mn) {
        if (mn == "add" || mn == "sub") && !rest.contains("/m") {
            // 交回尾部整数分派, 但 C 裁判链里 sve 之后还有 sme/其余组;
            // 这里按 C 的 return 1 处理 (诊断 C 裁判会继续走 sme)
            return (1, vec![], String::new());
        }
        let mut work = rest.as_bytes().to_vec(); work.truncate(2047);
        let t = sve_split(&work, 8);
        let n = t.len();
        let g = |k: usize| -> Vec<u8> { t.get(k).cloned().unwrap_or_default() };
        if mn == "ptrue" || mn == "ptrues" {
            let ptrues = mn == "ptrues";
            let ok = n >= 1 && n <= 2 && sve_preg(&g(0)).is_some_and(|x| x.2 == 3)
                     && (n != 2 || sve_pattern(&g(1)).is_some());
            if !ok { return bad_op(mn); }
            let (pd, sz, _) = sve_preg(&g(0)).unwrap();
            let pat = if n == 2 { sve_pattern(&g(1)).unwrap() } else { 31 };
            if pred_count(pat) == 0 {
                return bad(format!("{}: pattern #{} 未建模", mn, pat));
            }
            let w = w32(0x2518E000u64 | ((sz as u64) << 22) | ((pat as u64) << 5) |
                        ((ptrues as u64) << 4) | pd as u64);
            return hit(Ok(vec![w]));
        }
        if mn.starts_with("while") {
            let u = if (mn.as_bytes()[5] == b'l' && mn.as_bytes()[6] == b'o') || mn == "whilels" { 1 } else { 0 };
            let eq = if mn == "whilele" || mn == "whilels" { 1 } else { 0 };
            let ok = n == 3 && sve_preg(&g(0)).is_some_and(|x| x.2 == 3)
                     && sve_gpr(&g(1)).is_some() && sve_gpr(&g(2)).is_some()
                     && sve_gpr(&g(1)).unwrap().1 == sve_gpr(&g(2)).unwrap().1;
            if !ok { return bad_op(mn); }
            let (pd, sz, _) = sve_preg(&g(0)).unwrap();
            let (r1, sf1, _) = (sve_gpr(&g(1)).unwrap().0, sve_gpr(&g(1)).unwrap().1, 0);
            let r2 = sve_gpr(&g(2)).unwrap().0;
            let w = w32(0x25200400u64 | ((sz as u64) << 22) | ((r2 as u64) << 16) |
                        ((sf1 as u64) << 12) | ((u as u64) << 11) | ((r1 as u64) << 5) |
                        ((eq as u64) << 4) | pd as u64);
            return hit(Ok(vec![w]));
        }
        if mn == "add" || mn == "sub" {
            let op = if mn == "sub" { 1u64 } else { 0 };
            let p0 = sve_zreg(&g(0)); let p1 = sve_preg(&g(1));
            let p2 = sve_zreg(&g(2)); let p3 = sve_zreg(&g(3));
            let ok = n == 4 && p0.is_some() && p1.is_some_and(|x| x.2 == 1)
                     && p2.is_some() && p3.is_some();
            if !ok { return bad_op(mn); }
            let (zdn, sz) = p0.unwrap(); let (pg, _, _) = p1.unwrap();
            let (r1, sza) = p2.unwrap(); let (zm, szb) = p3.unwrap();
            if pg > 7 { return bad(format!("{}: 谓词寄存器须为 p0..p7 (官方 Pg 3 位)", mn)); }
            if r1 != zdn || sza != sz || szb != sz {
                return bad(format!("{}: Zdn/排列必须与官方约束一致", mn));
            }
            let w = w32(0x04000000u64 | ((sz as u64) << 22) | (op << 16) |
                        ((pg as u64) << 10) | ((zm as u64) << 5) | zdn as u64);
            return hit(Ok(vec![w]));
        }
        /* ld1b / st1b */
        {
            let ld = mn == "ld1b";
            let p0 = sve_zreg(&g(0)); let p1 = sve_preg(&g(1));
            if !(n == 3 && p0.is_some() && p1.is_some()) { return bad_op(mn); }
            let (zt, sz) = p0.unwrap(); let (pg, _, suf) = p1.unwrap();
            if suf != (if ld { 2 } else { 0 }) { return bad_op(mn); }
            if pg > 7 { return bad(format!("{}: 谓词寄存器须为 p0..p7 (官方 Pg 3 位)", mn)); }
            let p2 = sve_addr(&g(2));
            if p2.is_none() { return bad_op(mn); }
            let (r1, imm4, _sf) = p2.unwrap();
            let dt = sz << 1;
            let w = w32(if ld { 0xA400A000u64 } else { 0xE400E000u64 } |
                        ((dt as u64) << 20) | (((imm4 & 15) as u64) << 16) |
                        ((pg as u64) << 10) | ((r1 as u64) << 5) | zt as u64);
            return hit(Ok(vec![w]));
        }
    }

    (1, vec![], String::new())
}

/// C ABI: SIMD/FP 前置组第七片决策。
/// # Safety
/// mn/rest 为 NUL 结尾 C 字符串; out 指向单个 UkRsInstrOut。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_asm_vprefix7(
    mn: *const c_char, rest: *const c_char, out: *mut UkRsInstrOut,
) -> c_int {
    catch_unwind(|| {
        if mn.is_null() || rest.is_null() || out.is_null() { return -99; }
        let m = match CStr::from_ptr(mn).to_str() { Ok(x) => x, Err(_) => return -99 };
        let r = match CStr::from_ptr(rest).to_str() { Ok(x) => x, Err(_) => return -99 };
        let (rc, ws, e) = decide7(m, r);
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
    fn tables() { assert_eq!(pattern_table().len(), 17); }
    #[test]
    fn ptrue_ok() { assert_eq!(decide7("ptrue","p0.b").0, 0); }
    #[test]
    fn while_ok() { assert_eq!(decide7("whilelt","p0.s, x1, x2").0, 0); }
    #[test]
    fn sve_add_ok() { assert_eq!(decide7("add","z0.s, p0/m, z0.s, z1.s").0, 0); }
    #[test]
    fn smstart_ok() { assert_eq!(decide7("smstart","sm").0, 0); }
    #[test]
    fn zero_ok() { assert_eq!(decide7("zero","{za}").0, 0); }
    #[test]
    fn miss() { assert_eq!(decide7("zip1","v0.8b, v1.8b, v2.8b").0, 1); }
}
