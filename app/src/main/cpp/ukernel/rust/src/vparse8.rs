//! 阶段 2 第十八步: SIMD/FP 前置组第八片 (ldst_replicate / intops) 走 Rust。
//!
//! `asm_ldst_replicate` (ld1r..ld4r 广播形式, 复用 enc2 kind 25
//! `e_ldst_lane`) 与 `asm_intops` (位域别名/扩展别名/EXTR/DP3/DP2/DP1
//! 五张表, 复用 enc kind 3/14/15 与 enc2 kind 48/49) 两组的解析与决策
//! 搬进 Rust; C 包装 `asm_vprefix8_wrap` 只剩 `emit32`。
//!
//! `asm_intops` 的 `parse_expr` 依赖符号表与 pass, 因此本片 FFI 额外携带
//! 平行 `names`/`vals` 数组, 复用 `parse::parse_expr` 的既有实现 (不复制)。
//!
//! 三份无共享实现:
//!   - C:      `asm_ldst_replicate_c` / `asm_intops_c` 真实发射
//!   - Rust:   `uk_rs_asm_vprefix8`
//!   - Python: `tools/rust_vprefix8_diff.py` 从 C 源独立解析 5 张表 + 决策/编码模型

use std::ffi::{c_char, c_int, CStr};
use std::panic::catch_unwind;

use crate::instr::UkRsInstrOut;
use crate::enc::encode;
use crate::enc2::encode2;
use crate::parse::{parse_expr, parse_num, parse_reg, skipws, trim, Sym};
use crate::vparse::{bad, hit, sf_parse_reg};

#[derive(Clone, Copy)] pub struct EBF { pub n: &'static str, pub opc: u32, pub mode: u32 }
#[derive(Clone, Copy)] pub struct EXT1 { pub n: &'static str, pub opc: u32, pub imms: u32 }
#[derive(Clone, Copy)] pub struct DP3 { pub n: &'static str, pub op54: u32, pub o0: u32 }
#[derive(Clone, Copy)] pub struct DP2 { pub n: &'static str, pub opc: u32, pub wide: u32 }
#[derive(Clone, Copy)] pub struct DP1 { pub n: &'static str, pub opc: u32, pub need64: u32 }

fn encw(kind: u32, a: &[u64]) -> Result<Vec<u32>, String> {
    let r = if kind >= 23 { encode2(kind, a) } else { encode(kind, a) };
    r.map(|w| vec![w])
}
fn cbytes(s: &[u8], n: usize) -> Vec<u8> { let mut v = s.to_vec(); v.truncate(n); v }
fn tok_list(lst: &[u8], mx: usize) -> (Vec<Vec<u8>>, bool) {
    let mut out = Vec::new(); let mut i = 0usize;
    while i < lst.len() && out.len() < mx {
        while i < lst.len() && lst[i] == b',' { i += 1; }
        if i >= lst.len() { break; }
        let st = i;
        while i < lst.len() && lst[i] != b',' { i += 1; }
        out.push(trim(&lst[st..i]).to_vec());
    }
    let mut j = i;
    while j < lst.len() && lst[j] == b',' { j += 1; }
    (out, j < lst.len())
}
fn sf_reg_b(b: &[u8]) -> Option<(u32, String, i32)> {
    sf_parse_reg(&String::from_utf8_lossy(b))
}
fn preg(b: &[u8]) -> Option<(u32, i32, i32)> { parse_reg(b) }
fn pnum(b: &[u8]) -> Option<u64> { parse_num(b) }
fn pexpr(b: &[u8], syms: &[Sym], pass: i32) -> Option<u64> {
    parse_expr(&String::from_utf8_lossy(b), syms, pass)
}


fn bf_table() -> &'static [EBF] { &[
    EBF { n: "ubfx", opc: 2, mode: 0 },
    EBF { n: "ubfiz", opc: 2, mode: 1 },
    EBF { n: "sbfx", opc: 0, mode: 0 },
    EBF { n: "sbfiz", opc: 0, mode: 1 },
    EBF { n: "bfi", opc: 1, mode: 1 },
    EBF { n: "bfxil", opc: 1, mode: 0 },
] }
fn ext1_table() -> &'static [EXT1] { &[
    EXT1 { n: "uxtb", opc: 2, imms: 7 },
    EXT1 { n: "uxth", opc: 2, imms: 15 },
    EXT1 { n: "sxtb", opc: 0, imms: 7 },
    EXT1 { n: "sxth", opc: 0, imms: 15 },
    EXT1 { n: "sxtw", opc: 0, imms: 31 },
    EXT1 { n: "uxtw", opc: 2, imms: 31 },   /* FIX44 同 C ext1 */
] }
fn dp3_table() -> &'static [DP3] { &[
    DP3 { n: "mneg", op54: 0, o0: 1 },
    DP3 { n: "smaddl", op54: 1, o0: 0 },
    DP3 { n: "smsubl", op54: 1, o0: 1 },
    DP3 { n: "umaddl", op54: 5, o0: 0 },
    DP3 { n: "umsubl", op54: 5, o0: 1 },
    DP3 { n: "smull", op54: 1, o0: 0 },
    DP3 { n: "umull", op54: 5, o0: 0 },
    DP3 { n: "smulh", op54: 2, o0: 0 },
    DP3 { n: "umulh", op54: 6, o0: 0 },
] }
fn dp2_table() -> &'static [DP2] { &[
    DP2 { n: "lslv", opc: 8, wide: 0 },
    DP2 { n: "lsrv", opc: 9, wide: 0 },
    DP2 { n: "asrv", opc: 10, wide: 0 },
    DP2 { n: "rorv", opc: 11, wide: 0 },
    DP2 { n: "crc32b", opc: 16, wide: 0 },
    DP2 { n: "crc32h", opc: 17, wide: 0 },
    DP2 { n: "crc32w", opc: 18, wide: 0 },
    DP2 { n: "crc32x", opc: 19, wide: 1 },
    DP2 { n: "crc32cb", opc: 20, wide: 0 },
    DP2 { n: "crc32ch", opc: 21, wide: 0 },
    DP2 { n: "crc32cw", opc: 22, wide: 0 },
    DP2 { n: "crc32cx", opc: 23, wide: 1 },
] }
fn dp1_table() -> &'static [DP1] { &[
    DP1 { n: "rbit", opc: 0, need64: 0 },
    DP1 { n: "rev16", opc: 1, need64: 0 },
    DP1 { n: "rev", opc: 2, need64: 0 },
    DP1 { n: "rev32", opc: 2, need64: 1 },
    DP1 { n: "clz", opc: 4, need64: 0 },
    DP1 { n: "cls", opc: 5, need64: 0 },
] }

/// 第八片 2 组决策: rc=1 表示交回 C 前置链; rc=-1 且无 err 表示 C 的静默失败。
pub(crate) fn decide8(mn: &str, rest: &str, syms: &[Sym], pass: i32) -> (i32, Vec<u32>, String) {
    /* ---- asm_ldst_replicate ---- */
    let mb = mn.as_bytes();
    if mb.len() == 4 && mb[0] == b'l' && mb[1] == b'd' && mb[3] == b'r'
       && (b'1'..=b'4').contains(&mb[2]) {
        let selem = (mb[2] - b'0') as u32;
        let work = cbytes(rest.as_bytes(), 2047);
        let lb = work.iter().position(|&c| c == b'{');
        let rb = work.iter().position(|&c| c == b'}');
        if lb.is_none() || rb.is_none() || rb.unwrap() < lb.unwrap() {
            return bad(format!("{}: 需要 {{向量寄存器列表}}", mn));
        }
        let lbi = lb.unwrap(); let rbi = rb.unwrap();
        let mut p = skipws(&work[rbi+1..]);
        if p.first() == Some(&b'[') && p.get(1).map_or(false, |c| c.is_ascii_digit()) {
            return bad(format!("{}: 广播形式不带 lane 索引", mn));
        }
        let list = cbytes(&work[lbi+1..rbi], 255);
        let (items, overflow) = tok_list(&list, 4);
        let mut regs = [0u32;4]; let mut arr = [String::new(),String::new(),String::new(),String::new()];
        let mut nreg = 0usize;
        for it in &items {
            let z = sf_reg_b(it);
            if z.is_none() || it.first() != Some(&b'v') || z.as_ref().unwrap().2 >= 0 {
                return bad(format!("{}: bad vector register '{}'", mn, String::from_utf8_lossy(it)));
            }
            let z = z.unwrap(); regs[nreg] = z.0; arr[nreg] = z.1; nreg += 1;
        }
        if overflow { return bad(format!("{}: 寄存器列表过长", mn)); }
        if nreg != selem as usize {
            return bad(format!("{}: 需要恰好 {} 个连续向量寄存器", mn, selem));
        }
        let (q, size) = match crate::vparse6::ldm_table().iter().find(|x| x.0 == arr[0]) {
            Some(x) => (x.1, x.2),
            None => return bad(format!("{}: 不支持的排列 '{}'", mn, arr[0])),
        };
        for k in 1..selem as usize {
            if arr[k] != arr[0] || regs[k] != ((regs[0] + k as u32) & 31) {
                return bad(format!("{}: 寄存器列表必须连续且排列一致", mn));
            }
        }
        let rt = regs[0];
        let r = (selem - 1) & 1;
        let opcode = 6u32 | ((selem - 1) >> 1);
        let ebytes = 1u32 << size;
        if p.first() == Some(&b',') { p = skipws(&p[1..]); }
        if p.first() != Some(&b'[') { return bad(format!("{}: 需要 [基址]", mn)); }
        let cl = match p.iter().position(|&c| c == b']') {
            Some(x) => x,
            None => return bad(format!("{}: 基址缺少 ']'", mn)),
        };
        let base = cbytes(&p[1..cl], 31);
        let rn = match preg(&trim(&base)) {
            Some(x) => x.0,
            None => return bad(format!("{}: bad base '{}'", mn,
                                       String::from_utf8_lossy(&trim(&base)))),
        };
        let mut rm = 0u32; let mut post = 0u32;
        let p2 = skipws(&p[cl+1..]);
        if p2.first() == Some(&b',') {
            let imm = trim(&p2[1..]).to_vec();
            post = 1;
            if imm.first() == Some(&b'#') {
                if pnum(&imm[1..]) != Some((selem * ebytes) as u64) {
                    return bad(format!("{}: 立即数后索引应为 #{} (selem*ebytes, 官方 size 编码)",
                                       mn, selem * ebytes));
                }
                rm = 31;
            } else {
                match preg(&imm) {
                    Some(x) if x.0 != 31 && x.2 != 0 => rm = x.0,
                    _ => return bad(format!("{}: 后索引寄存器应为 x0..x30", mn)),
                }
            }
        }
        return hit(encw(25, &[q as u64, post as u64, 1, r as u64, rm as u64,
                             opcode as u64, 0, size as u64, rn as u64, rt as u64]));
    }

    /* ---- asm_intops ---- */
    let work = cbytes(rest.as_bytes(), 2047);
    let (tok, _overflow) = tok_list(&work, 4);   // C 丢弃第 5 个及以后
    let n = tok.len();
    // AdvSIMD two-reg misc 同名助记符必须让后续 asm_misc 处理
    if n >= 1 && tok[0].first() == Some(&b'v') && tok[0].contains(&b'.') {
        return (1, vec![], String::new());
    }
    macro_rules! ireg {
        ($i:expr) => {{
            match preg(&tok[$i]) {
                Some(x) => (x.0, x.2),
                None => return bad(format!("{}: bad register '{}'", mn,
                                           String::from_utf8_lossy(&tok[$i]))),
            }
        }};
    }
    macro_rules! immat {
        ($i:expr) => {{
            match pexpr(&tok[$i], syms, pass) {
                Some(x) => x,
                None => return bad(format!("{}: bad immediate '{}'", mn,
                                           String::from_utf8_lossy(&tok[$i]))),
            }
        }};
    }

    /* 位域别名 */
    let bf = bf_table().iter().find(|o| o.n == mn);
    if bf.is_some() || mn == "bfc" {
        let isbfc = mn == "bfc";
        let need = if isbfc { 3 } else { 4 };
        if n != need { return (-1, vec![], String::new()); }  // C: 静默 return -1
        let (rd, i0) = ireg!(0);
        let width = if i0 != 0 { 64u32 } else { 32u32 };
        let sf0 = i0 as u32;
        let mut rn = 31u32;
        if !isbfc {
            let (r1, i1) = ireg!(1);
            rn = r1;
            if i1 != i0 { return bad(format!("{}: 源/目标寄存器宽度必须一致", mn)); }
        }
        let lsb = immat!(if isbfc { 1 } else { 2 }) as u32;
        let wid = immat!(if isbfc { 2 } else { 3 }) as u32;
        if wid == 0 || wid > width || lsb.wrapping_add(wid) > width {
            return bad(format!("{}: lsb/width 越界 (width={})", mn, width));
        }
        let (immr, imms) = if isbfc || bf.map_or(false, |o| o.mode == 1) {
            ((width.wrapping_sub(lsb)) & (width - 1), wid - 1)
        } else { (lsb, lsb + wid - 1) };
        let opc = if isbfc { 1 } else { bf.unwrap().opc };
        return hit(encw(3, &[sf0 as u64, opc as u64, rd as u64, rn as u64,
                            immr as u64, imms as u64]));
    }
    /* 扩展别名 */
    if let Some(o) = ext1_table().iter().find(|x| x.n == mn) {
        if n != 2 { return (-1, vec![], String::new()); }
        let (r0, i0) = ireg!(0);
        let (r1, _i1) = ireg!(1);
        if o.opc == 0 && i0 == 0 { return bad(format!("{}: 目标应为 xN", mn)); }
        if o.imms == 31 && i0 == 0 { return bad(format!("{}: 目标应为 xN", mn)); }
        if o.opc == 2 && o.imms != 31 && i0 != 0 { return bad(format!("{}: 目标应为 wN", mn)); }
        return hit(encw(3, &[i0 as u64, o.opc as u64, r0 as u64, r1 as u64,
                            0, o.imms as u64]));
    }
    /* EXTR */
    if mn == "extr" {
        if n != 4 { return (-1, vec![], String::new()); }
        let mut reg = [0u32;4]; let mut is64 = [0i32;4];
        for k in 0..3 { let (r, i) = ireg!(k); reg[k] = r; is64[k] = i; }
        if is64[1] != is64[0] || is64[2] != is64[0] {
            return bad("extr: 三个寄存器宽度必须一致".to_string());
        }
        let a = immat!(3);
        let width = if is64[0] != 0 { 64u64 } else { 32u64 };
        if a >= width { return bad("extr: lsb 越界".to_string()); }
        return hit(encw(49, &[is64[0] as u64, reg[2] as u64, a, reg[1] as u64, reg[0] as u64]));
    }
    /* DP (3 source) */
    if let Some(o) = dp3_table().iter().find(|x| x.n == mn) {
        let mul = matches!(mn, "smull"|"umull"|"smulh"|"umulh"|"mneg");
        let need = if mul { 3 } else { 4 };
        if n != need { return (-1, vec![], String::new()); }
        let mut reg = [0u32;4]; let mut is64 = [0i32;4];
        for k in 0..3 { let (r, i) = ireg!(k); reg[k] = r; is64[k] = i; }
        let (rd, rn, rm) = (reg[0], reg[1], reg[2]);
        let mut ra = 31u32;
        if !mul { let (r, i) = ireg!(3); ra = r; is64[3] = i; }
        if o.op54 == 0x1 || o.op54 == 0x5 {
            if is64[0] == 0 || is64[1] != 0 || is64[2] != 0 || (n == 4 && is64[3] == 0) {
                return bad(format!("{}: 加宽乘要求 wN,wM,xA,xD", mn));
            }
            return hit(encw(15, &[1, o.op54 as u64, o.o0 as u64, rm as u64,
                                 ra as u64, rn as u64, rd as u64]));
        }
        if o.op54 == 0x2 || o.op54 == 0x6 {
            if is64[0] == 0 || is64[1] == 0 || is64[2] == 0 {
                return bad(format!("{}: 要求全部 xN", mn));
            }
            return hit(encw(15, &[1, o.op54 as u64, 0, rm as u64, 31,
                                 rn as u64, rd as u64]));
        }
        if n != 3 || is64[1] != is64[0] || is64[2] != is64[0] {
            return bad("mneg: 三个寄存器宽度必须一致".to_string());
        }
        return hit(encw(15, &[is64[0] as u64, 0, 1, rm as u64, 31, rn as u64, rd as u64]));
    }
    /* DP (2 source) */
    if let Some(o) = dp2_table().iter().find(|x| x.n == mn) {
        if n != 3 { return (-1, vec![], String::new()); }
        let mut reg = [0u32;4]; let mut is64 = [0i32;4];
        for k in 0..3 { let (r, i) = ireg!(k); reg[k] = r; is64[k] = i; }
        let (rd, rn, rm) = (reg[0], reg[1], reg[2]);
        let crc = o.opc >= 16;
        if crc {
            if is64[0] != 0 || is64[1] != 0 || is64[2] != o.wide as i32 {
                return bad(format!("{}: CRC32 要求 wD,wN 与对应宽度的源寄存器", mn));
            }
            return hit(encw(14, &[o.wide as u64, o.opc as u64, rm as u64, rn as u64, rd as u64]));
        }
        if is64[1] != is64[0] || is64[2] != is64[0] {
            return bad(format!("{}: 三个寄存器宽度必须一致", mn));
        }
        return hit(encw(14, &[is64[0] as u64, o.opc as u64, rm as u64, rn as u64, rd as u64]));
    }
    /* DP (1 source) */
    if let Some(o) = dp1_table().iter().find(|x| x.n == mn) {
        if n != 2 { return (-1, vec![], String::new()); }
        let mut reg = [0u32;4]; let mut is64 = [0i32;4];
        for k in 0..2 { let (r, i) = ireg!(k); reg[k] = r; is64[k] = i; }
        if o.need64 != 0 && is64[0] == 0 { return bad(format!("{}: 要求 xN", mn)); }
        if is64[1] != is64[0] { return bad(format!("{}: 源/目标宽度不一致", mn)); }
        let opc = if mn == "rev" && is64[0] != 0 { 3 } else { o.opc };
        return hit(encw(48, &[is64[0] as u64, opc as u64, reg[1] as u64, reg[0] as u64]));
    }
    (1, vec![], String::new())
}

/// C ABI: SIMD/FP 前置组第八片决策 (额外携带符号表供 parse_expr)。
/// # Safety
/// mn/rest 为 NUL 结尾 C 字符串; nm/vl 指向 nsym 个并行元素; out 指向单个 UkRsInstrOut。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_asm_vprefix8(
    mn: *const c_char, rest: *const c_char,
    nm: *const *const c_char, vl: *const u64, nsym: u32, pass: i32,
    out: *mut UkRsInstrOut,
) -> c_int {
    catch_unwind(|| {
        if mn.is_null() || rest.is_null() || out.is_null() { return -99; }
        if nsym > 0 && (nm.is_null() || vl.is_null()) { return -99; }
        let m = match CStr::from_ptr(mn).to_str() { Ok(x) => x, Err(_) => return -99 };
        let r = match CStr::from_ptr(rest).to_str() { Ok(x) => x, Err(_) => return -99 };
        let mut syms: Vec<Sym> = Vec::with_capacity(nsym as usize);
        for i in 0..nsym as usize {
            let p = unsafe { *nm.add(i) };
            if p.is_null() { return -99; }
            let name = match CStr::from_ptr(p).to_str() { Ok(x) => x, Err(_) => return -99 };
            syms.push(Sym { name, val: unsafe { *vl.add(i) } });
        }
        let (rc, ws, e) = decide8(m, r, &syms, pass);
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
    fn tables() {
        assert_eq!(bf_table().len(), 6); assert_eq!(ext1_table().len(), 6);
        assert_eq!(dp3_table().len(), 9); assert_eq!(dp2_table().len(), 12);
        assert_eq!(dp1_table().len(), 6);
    }
    #[test]
    fn replicate_ok() { assert_eq!(decide8("ld1r","{v0.8b}, [x1]", &[], 2).0, 0); }
    #[test]
    fn bitfield_ok() { assert_eq!(decide8("ubfx","x0, x1, #4, #8", &[], 2).0, 0); }
    #[test]
    fn dp3_ok() { assert_eq!(decide8("smaddl","x0, w1, w2, x3", &[], 2).0, 0); }
    #[test]
    fn miss() { assert_eq!(decide8("add","x0, x1, x2", &[], 2).0, 1); }
}
