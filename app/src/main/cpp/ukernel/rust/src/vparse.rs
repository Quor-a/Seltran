//! 阶段 2 第十一步: SIMD/FP 前置组第一片 (perm/tbl/ext/dup) 走 Rust。
//!
//! `src/uk_arm64_asm.c` 的 `asm_prefix_groups` 按固定顺序调 21 个
//! `asm_*` 组; 本片把其中 4 组（ZIP/UZP/TRN 重排、TBL/TBX 查表、
//! EXT 提取、DUP 复制）的**解析 + 决策**搬进 Rust, 复用 crate 内
//! `enc2::encode2` (kind 33/42/43/44) 输出最终指令字序列, 复用
//! `instr.rs` 的 `UkRsInstrOut` 作 C ABI 输出; C 包装只剩 `emit32`。
//! 其余 17 组返回 rc=1 交回 C 前置链。
//!
//! 三份无共享实现:
//!   - C:      `asm_perm_c`/`asm_tbl_c`/`asm_ext_c`/`asm_dup_c` 真实发射
//!   - Rust:   `uk_rs_asm_vprefix` 决策 + enc2 编码
//!   - Python: `tools/rust_vprefix_diff.py` 独立解析/编码模型

use std::ffi::{c_char, c_int, CStr};
use std::panic::catch_unwind;

use crate::instr::UkRsInstrOut;
use crate::enc2::encode2;

fn is_ws(c: u8) -> bool { matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') }
fn trim(b: &[u8]) -> Vec<u8> {
    let mut a = 0; let mut z = b.len();
    while a < z && is_ws(b[a]) { a += 1; }
    while z > a && is_ws(b[z-1]) { z -= 1; }
    b[a..z].to_vec()
}
pub(crate) fn trim_s(s: &str) -> String { String::from_utf8_lossy(&trim(s.as_bytes())).into_owned() }
/// 对齐 C `strtok(work, ",")`: 跳过连续分隔符, 最多 max 项, 每项再 trim。
pub(crate) fn strtok_comma(s: &str, max: usize) -> Vec<String> {
    let b = s.as_bytes();
    let mut out = Vec::new(); let mut i = 0;
    while i < b.len() && out.len() < max {
        while i < b.len() && b[i] == b',' { i += 1; }
        if i >= b.len() { break; }
        let st = i;
        while i < b.len() && b[i] != b',' { i += 1; }
        out.push(trim_s(&String::from_utf8_lossy(&b[st..i])));
    }
    out
}
/// 对齐 C `snprintf(b,64,"%s",s)`: 截断 63 字节。
fn c64(s: &str) -> Vec<u8> { let mut v = s.as_bytes().to_vec(); v.truncate(63); v }

/// 返回 (reg, arr, idx); idx=-1 表示无 lane。
pub(crate) fn sf_parse_reg(s: &str) -> Option<(u32, String, i32)> {
    let b = c64(s);
    let mut idx = -1i32;
    if b.is_empty() { return None; }
    if b[0] != b'v' {
        if !matches!(b[0], b'b'|b's'|b'd'|b'h'|b'w'|b'x') { return None; }
        let arr = String::from_utf8_lossy(&b[..1]).into_owned();
        if (b[0] == b'w' || b[0] == b'x') && &b[1..] == b"zr" {
            return Some((31, arr, idx));
        }
        let q = String::from_utf8_lossy(&b[1..]).into_owned();
        // strtoul(...,10): 纯十进制数字, 非空, 允许 >31 检查
        if q.is_empty() || !q.bytes().all(|c| c.is_ascii_digit()) { return None; }
        let v: u64 = q.parse().unwrap_or(u64::MAX);
        if v > 31 { return None; }
        return Some((v as u32, arr, idx));
    }
    let dot = b.iter().position(|&c| c == b'.')?;
    let head = String::from_utf8_lossy(&b[1..dot]).into_owned();
    if head.is_empty() || !head.bytes().all(|c| c.is_ascii_digit()) { return None; }
    let v: u64 = head.parse().unwrap_or(u64::MAX);
    if v > 31 { return None; }
    let reg = v as u32;
    let mut tail = b[dot+1..].to_vec();
    if let Some(br) = tail.iter().position(|&c| c == b'[') {
        let cl = tail.iter().skip(br).position(|&c| c == b']')? + br;
        let iv_s = String::from_utf8_lossy(&tail[br+1..cl]).into_owned();
        if iv_s.is_empty() || !iv_s.bytes().all(|c| c.is_ascii_digit()) { return None; }
        let iv: i64 = iv_s.parse().unwrap_or(-1);
        if iv < 0 || iv > 15 { return None; }
        idx = iv as i32;
        tail.truncate(br);
    }
    // snprintf(arr,8,"%s",dot+1): 截断 7 字节
    let mut arr = tail; arr.truncate(7);
    Some((reg, String::from_utf8_lossy(&arr).into_owned(), idx))
}

/// 整数 three same 排列 -> (Q,size)。
pub(crate) fn sf_arrange(a: &str) -> Option<(u32, u32)> {
    Some(match a {
        "8b" => (0,0), "16b" => (1,0), "4h" => (0,1), "8h" => (1,1),
        "2s" => (0,2), "4s" => (1,2), "2d" => (1,3), _ => return None,
    })
}

fn enc_words(kind: u32, a: &[u64]) -> Result<Vec<u32>, String> {
    encode2(kind, a).map(|w| vec![w])
}
pub(crate) fn bad(msg: String) -> (i32, Vec<u32>, String) { (-1, vec![], msg) }
pub(crate) fn hit(r: Result<Vec<u32>, String>) -> (i32, Vec<u32>, String) {
    match r { Ok(w) => (0, w, String::new()), Err(e) => bad(e) }
}

/// 第一片 4 组决策: rc=1 表示交回 C 前置链。
fn decide(mn: &str, rest: &str) -> (i32, Vec<u32>, String) {
    /* ---- asm_perm ---- */
    const PERM: [(&str, u64); 6] = [("uzp1",1),("trn1",2),("zip1",3),
                                    ("uzp2",5),("trn2",6),("zip2",7)];
    if let Some((_, opc3)) = PERM.iter().find(|(n,_)| *n == mn) {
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
        if arr[0] != arr[1] || arr[0] != arr[2] {
            return bad(format!("{}: 三个操作数排列必须一致", mn));
        }
        let (q, size) = match sf_arrange(&arr[0]) {
            Some(x) => x, None => return bad(format!("{}: 不支持的排列 '{}'", mn, arr[0])),
        };
        if size == 3 && q == 0 {
            return bad(format!("{}: 2D 排列需 Q=1 (官方 size::Q=='110' RESERVED)", mn));
        }
        return hit(enc_words(42, &[q as u64, size as u64, reg[2] as u64,
                           *opc3, reg[1] as u64, reg[0] as u64]));
    }
    /* ---- asm_tbl ---- */
    if mn == "tbl" || mn == "tbx" {
        let op = if mn == "tbx" { 1u64 } else { 0 };
        let w = rest.as_bytes().to_vec();
        let lb = w.iter().position(|&c| c == b'{');
        let rb = w.iter().position(|&c| c == b'}');
        let (lb, rb) = match (lb, rb) {
            (Some(a), Some(b)) if b > a => (a, b),
            _ => return bad(format!("{}: 需要 {{ vN.16b, ... }} 表列表", mn)),
        };
        let mut prefix = trim(&w[..lb]);
        while matches!(prefix.last(), Some(b',') | Some(b' ')) { prefix.pop(); }
        let prefix = trim(&prefix);
        let mut p = trim(&w[rb+1..]);
        if p.first() == Some(&b',') { p = trim(&p[1..]); }
        let ds = String::from_utf8_lossy(&prefix).into_owned();
        let ps = String::from_utf8_lossy(&p).into_owned();
        let dz = sf_parse_reg(&ds); let pz = sf_parse_reg(&ps);
        if dz.is_none() || !ds.starts_with('v') || dz.as_ref().unwrap().2 >= 0 ||
           pz.is_none() || !ps.starts_with('v') || pz.as_ref().unwrap().2 >= 0 {
            return bad(format!("{}: 需要 vD.(8b|16b), {{ ... }}, vM.(8b|16b)", mn));
        }
        let dreg = dz.as_ref().unwrap().0; let darr = dz.as_ref().unwrap().1.clone();
        let mreg = pz.as_ref().unwrap().0; let marr = pz.as_ref().unwrap().1.clone();
        if darr != "8b" && darr != "16b" {
            return bad(format!("{}: 目标排列应为 8b/16b", mn));
        }
        let q = if darr == "16b" { 1u64 } else { 0 };
        if marr != darr { return bad(format!("{}: 索引排列应与目标一致 ({})", mn, darr)); }
        let list = String::from_utf8_lossy(&w[lb+1..rb]).into_owned();
        let items = strtok_comma(&list, 5);
        let mut lreg0 = 0u32; let mut nreg = 0usize;
        for item in &items {
            if nreg == 4 { return bad(format!("{}: 表寄存器最多 4 个 (官方)", mn)); }
            let z = sf_parse_reg(item);
            if z.is_none() || !item.starts_with('v') || z.as_ref().unwrap().2 >= 0 ||
               z.as_ref().unwrap().1 != "16b" {
                return bad(format!("{}: 表列表项应为 vN.16b ('{}')", mn, item));
            }
            let r = z.unwrap().0;
            if nreg == 0 { lreg0 = r; }
            else if r != ((lreg0 + nreg as u32) & 31) {
                return bad(format!("{}: 表寄存器须按 (Rn+i) MOD 32 连续", mn));
            }
            nreg += 1;
        }
        if nreg < 1 || nreg > 4 { return bad(format!("{}: 表寄存器数应为 1..4", mn)); }
        return hit(enc_words(43, &[q, mreg as u64, (nreg-1) as u64, op, lreg0 as u64, dreg as u64]));
    }
    /* ---- asm_ext ---- */
    if mn == "ext" {
        let tok = strtok_comma(rest, 4);
        if tok.len() != 4 || !tok[3].starts_with('#') {
            return bad("ext: 需要 vD.T, vN.T, vM.T, #imm".into());
        }
        let mut reg = [0u32;3]; let mut arr = [String::new(),String::new(),String::new()];
        for k in 0..3 {
            let z = sf_parse_reg(&tok[k]);
            if z.is_none() || !tok[k].starts_with('v') || z.as_ref().unwrap().2 >= 0 {
                return bad(format!("ext: 需要带排列的向量寄存器 '{}'", tok[k]));
            }
            reg[k] = z.as_ref().unwrap().0; arr[k] = z.unwrap().1;
        }
        if arr[0] != "8b" && arr[0] != "16b" { return bad("ext: 排列应为 8b/16b".into()); }
        let q = if arr[0] == "16b" { 1u64 } else { 0 };
        if arr[0] != arr[1] || arr[0] != arr[2] {
            return bad("ext: 三个向量排列必须一致".into());
        }
        let lim = if q == 1 { 15u64 } else { 7u64 };
        // strtoul(...,0): 0x/0/10 进制
        let t = &tok[3][1..];
        let im = parse_c_ulong(t);
        if im.is_none() || im.unwrap() > lim {
            return bad(format!("ext: 索引应为 #0..#{} (官方 Q::imm4)", lim));
        }
        return hit(enc_words(44, &[q, reg[2] as u64, im.unwrap(), reg[1] as u64, reg[0] as u64]));
    }
    /* ---- asm_dup ---- */
    if mn == "dup" {
        let tok = strtok_comma(rest, 2);
        if tok.len() != 2 { return bad("dup: 需要 2 个操作数".into()); }
        let z0 = sf_parse_reg(&tok[0]); let z1 = sf_parse_reg(&tok[1]);
        if z0.is_none() { return bad(format!("dup: 非法寄存器 '{}'", tok[0])); }
        if z1.is_none() { return bad(format!("dup: 非法寄存器 '{}'", tok[1])); }
        let (r0, a0, i0) = z0.unwrap(); let (r1, a1, i1) = z1.unwrap();
        if !tok[0].starts_with('v') {
            /* 标量 DUP: dup b/h/s/dD, vN.E[idx] */
            let el = tok[0].as_bytes()[0];
            let ee = match el { b'b'=>8u64, b'h'=>16, b's'=>32, b'd'=>64, _=>0 };
            if !matches!(el, b'b'|b'h'|b's'|b'd') || i0 >= 0 ||
               !tok[1].starts_with('v') || i1 < 0 ||
               a1.as_bytes()[0] != el || a1.len() != 1 {
                return bad("dup: 标量目标应为 b/h/s/dD, vN.E[idx] 且宽度一致".into());
            }
            if (i1 as u64) > 128 / ee - 1 { return bad("dup: lane 索引越界".into()); }
            let size = match ee { 8=>0u64, 16=>1, 32=>2, _=>3 };
            let imm5 = ((i1 as u64) << (size + 1)) | (1u64 << size);
            return hit(Ok(vec![0x5E000400u32 | ((imm5 as u32) << 16) |
                               (r1 << 5) | r0]));
        }
        if i0 >= 0 {
            return bad("dup: 目标应为带排列的向量寄存器 vD.T".into());
        }
        let (q, size) = match sf_arrange(&a0) {
            Some(x) => x, None => return bad("dup: 目标应为带排列的向量寄存器 vD.T".into()),
        };
        let esz = 8u64 << size; let sh = size + 1;
        let mut imm4 = 0u64; let imm5;
        let c1 = tok[1].as_bytes()[0];
        if c1 == b'w' || c1 == b'x' {
            imm4 = 1;
            if (esz == 64 && c1 != b'x') || (esz != 64 && c1 != b'w') {
                return bad("dup: 2D 用 x 源, 其余用 w 源".into());
            }
            imm5 = 1u64 << size;
            if size == 3 && q == 0 {
                return bad("dup: 2D 需 Q=1 (官方 imm5=x1000&&Q=0 UNDEFINED)".into());
            }
        } else if c1 == b'v' && i1 >= 0 {
            let el = a1.as_bytes()[0];
            let ee = match el { b'b'=>8u64, b'h'=>16, b's'=>32, b'd'=>64, _=>0 };
            if !matches!(el, b'b'|b'h'|b's'|b'd') {
                return bad("dup: 源 lane 排列应为 b/h/s/d".into());
            }
            if ee != esz { return bad("dup: 源 lane 元素宽度应与目标一致".into()); }
            if (i1 as u64) > 128 / esz - 1 { return bad("dup: lane 索引越界".into()); }
            if esz == 64 && q == 0 {
                return bad("dup: 2D 需 Q=1 (官方 imm5=x1000&&Q=0 UNDEFINED)".into());
            }
            imm5 = ((i1 as u64) << sh) | (1u64 << size);
        } else {
            return bad("dup: 源应为 vN.E[idx] 或 wN/xN".into());
        }
        return hit(enc_words(33, &[q as u64, imm5, imm4, r1 as u64, r0 as u64]));
    }
    (1, vec![], String::new())
}

/// 对齐 C strtoul(s,&ep,0): 0x/0/10 前缀, 不允许尾随字符, 溢出饱和。
pub(crate) fn parse_c_ulong(s: &str) -> Option<u64> {
    let b = s.as_bytes(); if b.is_empty() { return None; }
    // decode phase99: 0b/0B 二进制
    let (radix, st) = if b.len() >= 2 && b[0] == b'0' && (b[1] == b'x' || b[1] == b'X') {
        (16u64, 2usize)
    } else if b.len() >= 2 && b[0] == b'0' && (b[1] == b'b' || b[1] == b'B') {
        (2, 2)
    } else if b[0] == b'0' { (8, 0) } else { (10, 0) };
    let valid = |c: u8| -> bool {
        match radix { 16 => c.is_ascii_hexdigit(),
                      2 => c == b'0' || c == b'1',
                      8 => (b'0'..=b'7').contains(&c),
                      _ => c.is_ascii_digit() }
    };
    let mut i = st;
    while i < b.len() && valid(b[i]) { i += 1; }
    if i != b.len() { return None; }
    if i == st { return if radix == 8 && st == 0 { Some(0) } else { None }; }
    let mut v: u128 = 0;
    for &c in &b[st..i] {
        let x = match c { b'0'..=b'9' => (c-b'0') as u128,
                          b'a'..=b'f' => (c-b'a'+10) as u128,
                          b'A'..=b'F' => (c-b'A'+10) as u128, _ => return None };
        v = v * radix as u128 + x;
        if v > u64::MAX as u128 { return None; }  /* 第二阶段: ERANGE 拒绝, 不饱和 */
    }
    Some(v as u64)
}

/// C ABI: SIMD/FP 前置组第一片决策。
/// # Safety
/// mn/rest 为 NUL 结尾 C 字符串; out 指向单个 UkRsInstrOut。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_asm_vprefix(
    mn: *const c_char, rest: *const c_char, out: *mut UkRsInstrOut,
) -> c_int {
    catch_unwind(|| {
        if mn.is_null() || rest.is_null() || out.is_null() { return -99; }
        let m = match CStr::from_ptr(mn).to_str() { Ok(x) => x, Err(_) => return -99 };
        let r = match CStr::from_ptr(rest).to_str() { Ok(x) => x, Err(_) => return -99 };
        let (rc, ws, e) = decide(m, r);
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
    fn sf_reg() {
        assert_eq!(sf_parse_reg("v0.8b").unwrap().1, "8b");
        assert_eq!(sf_parse_reg("v3.d[2]").unwrap().2, 2);
        assert_eq!(sf_parse_reg("wzr").unwrap().0, 31);
        assert!(sf_parse_reg("v32.8b").is_none());
    }
    #[test]
    fn arrange() { assert_eq!(sf_arrange("2d"), Some((1,3))); assert_eq!(sf_arrange("zz"), None); }
    #[test]
    fn perm_ok() { assert_eq!(decide("zip1","v0.8b, v1.8b, v2.8b").0, 0); }
    #[test]
    fn dup_ok() { assert_eq!(decide("dup","v0.8b, w1").0, 0); }
    #[test]
    fn miss() { assert_eq!(decide("add","x0, x1, x2").0, 1); }
    #[test]
    fn err() { assert_eq!(decide("ext","v0.8b").0, -1); }
}
