//! 阶段 2 第十二步: SIMD/FP 前置组第二片 (abd/fabd/fp3/crypto) 走 Rust。
//!
//! 复用 `vparse.rs` 的 `sf_parse_reg`/`strtok_comma`/`bad`/`hit` 等辅助,
//! 把 4 组决策搬进 Rust:
//!   - `asm_abd`:  SABA/UABA/SABD/UABD 整数绝对差
//!   - `asm_fabd`: FABD (vector) 的 FP16/S/D 三张位图
//!   - `asm_fp3`:  FMADD/FMSUB/FNMADD/FNMSUB 标量浮点融合乘加 (e_fma3 kind 24)
//!   - `asm_crypto`: 31 项官方助记符表 + `a64_crypto_parse_fmt` 格式匹配
//!
//! `CRYPTO` 表由脚本从 `src/uk_arm64_int.h` 的 `a64_crypto_ops[]` 确定性
//! 生成, 与汇编/反汇编/解释器共用同一份官方定义, 不手抄。
//!
//! 三份无共享实现:
//!   - C:      `asm_abd_c` / `asm_fabd_c` / `asm_fp3_c` / `asm_crypto_c`
//!   - Rust:   `uk_rs_asm_vprefix2` (复用 enc2 kind 24)
//!   - Python: `tools/rust_vprefix2_diff.py` 独立解析/编码/格式匹配模型

use std::ffi::{c_char, c_int, CStr};
use std::panic::catch_unwind;

use crate::instr::UkRsInstrOut;
use crate::enc2::encode2;
use crate::vparse::{bad, hit, sf_arrange, sf_parse_reg, strtok_comma};

#[derive(Clone, Copy)]
pub struct CEntry {
    pub mn: &'static str, pub fmt: &'static str,
    #[allow(dead_code)] pub mask: u32, pub val: u32,
    pub nr: u32, pub rsh: [u32; 4],
    pub imm_sh: u32, pub imm_bits: u32,
}
fn crypto_table() -> &'static [CEntry] { &[
    CEntry { mn: "aese", fmt: "v%u.16b, v%u.16b", mask: 0xFFFFFC00, val: 0x4E284800, nr: 2, rsh: [0, 5, 0, 0], imm_sh: 0, imm_bits: 0 },
    CEntry { mn: "aesd", fmt: "v%u.16b, v%u.16b", mask: 0xFFFFFC00, val: 0x4E285800, nr: 2, rsh: [0, 5, 0, 0], imm_sh: 0, imm_bits: 0 },
    CEntry { mn: "aesmc", fmt: "v%u.16b, v%u.16b", mask: 0xFFFFFC00, val: 0x4E286800, nr: 2, rsh: [0, 5, 0, 0], imm_sh: 0, imm_bits: 0 },
    CEntry { mn: "aesimc", fmt: "v%u.16b, v%u.16b", mask: 0xFFFFFC00, val: 0x4E287800, nr: 2, rsh: [0, 5, 0, 0], imm_sh: 0, imm_bits: 0 },
    CEntry { mn: "sha1h", fmt: "s%u, s%u", mask: 0xFFFFFC00, val: 0x5E280800, nr: 2, rsh: [0, 5, 0, 0], imm_sh: 0, imm_bits: 0 },
    CEntry { mn: "sha1su1", fmt: "v%u.4s, v%u.4s", mask: 0xFFFFFC00, val: 0x5E281800, nr: 2, rsh: [0, 5, 0, 0], imm_sh: 0, imm_bits: 0 },
    CEntry { mn: "sha256su0", fmt: "v%u.4s, v%u.4s", mask: 0xFFFFFC00, val: 0x5E282800, nr: 2, rsh: [0, 5, 0, 0], imm_sh: 0, imm_bits: 0 },
    CEntry { mn: "sha1c", fmt: "q%u, s%u, v%u.4s", mask: 0xFFE0FC00, val: 0x5E000000, nr: 3, rsh: [0, 5, 16, 0], imm_sh: 0, imm_bits: 0 },
    CEntry { mn: "sha1p", fmt: "q%u, s%u, v%u.4s", mask: 0xFFE0FC00, val: 0x5E001000, nr: 3, rsh: [0, 5, 16, 0], imm_sh: 0, imm_bits: 0 },
    CEntry { mn: "sha1m", fmt: "q%u, s%u, v%u.4s", mask: 0xFFE0FC00, val: 0x5E002000, nr: 3, rsh: [0, 5, 16, 0], imm_sh: 0, imm_bits: 0 },
    CEntry { mn: "sha1su0", fmt: "v%u.4s, v%u.4s, v%u.4s", mask: 0xFFE0FC00, val: 0x5E003000, nr: 3, rsh: [0, 5, 16, 0], imm_sh: 0, imm_bits: 0 },
    CEntry { mn: "sha256h", fmt: "q%u, q%u, v%u.4s", mask: 0xFFE0FC00, val: 0x5E004000, nr: 3, rsh: [0, 5, 16, 0], imm_sh: 0, imm_bits: 0 },
    CEntry { mn: "sha256h2", fmt: "q%u, q%u, v%u.4s", mask: 0xFFE0FC00, val: 0x5E005000, nr: 3, rsh: [0, 5, 16, 0], imm_sh: 0, imm_bits: 0 },
    CEntry { mn: "sha256su1", fmt: "v%u.4s, v%u.4s, v%u.4s", mask: 0xFFE0FC00, val: 0x5E006000, nr: 3, rsh: [0, 5, 16, 0], imm_sh: 0, imm_bits: 0 },
    CEntry { mn: "sha512h", fmt: "q%u, q%u, v%u.2d", mask: 0xFFE0FC00, val: 0xCE608000, nr: 3, rsh: [0, 5, 16, 0], imm_sh: 0, imm_bits: 0 },
    CEntry { mn: "sha512h2", fmt: "q%u, q%u, v%u.2d", mask: 0xFFE0FC00, val: 0xCE608400, nr: 3, rsh: [0, 5, 16, 0], imm_sh: 0, imm_bits: 0 },
    CEntry { mn: "sha512su0", fmt: "v%u.2d, v%u.2d", mask: 0xFFFFFC00, val: 0xCEC08000, nr: 2, rsh: [0, 5, 0, 0], imm_sh: 0, imm_bits: 0 },
    CEntry { mn: "sha512su1", fmt: "v%u.2d, v%u.2d, v%u.2d", mask: 0xFFE0FC00, val: 0xCE608800, nr: 3, rsh: [0, 5, 16, 0], imm_sh: 0, imm_bits: 0 },
    CEntry { mn: "eor3", fmt: "v%u.16b, v%u.16b, v%u.16b, v%u.16b", mask: 0xFFE08000, val: 0xCE000000, nr: 4, rsh: [0, 5, 16, 10], imm_sh: 0, imm_bits: 0 },
    CEntry { mn: "rax1", fmt: "v%u.2d, v%u.2d, v%u.2d", mask: 0xFFE0FC00, val: 0xCE608C00, nr: 3, rsh: [0, 5, 16, 0], imm_sh: 0, imm_bits: 0 },
    CEntry { mn: "xar", fmt: "v%u.2d, v%u.2d, v%u.2d, #%u", mask: 0xFFE00000, val: 0xCE800000, nr: 3, rsh: [0, 5, 16, 0], imm_sh: 10, imm_bits: 6 },
    CEntry { mn: "bcax", fmt: "v%u.16b, v%u.16b, v%u.16b, v%u.16b", mask: 0xFFE08000, val: 0xCE200000, nr: 4, rsh: [0, 5, 16, 10], imm_sh: 0, imm_bits: 0 },
    CEntry { mn: "sm3ss1", fmt: "v%u.4s, v%u.4s, v%u.4s, v%u.4s", mask: 0xFFE08000, val: 0xCE400000, nr: 4, rsh: [0, 5, 16, 10], imm_sh: 0, imm_bits: 0 },
    CEntry { mn: "sm3tt1a", fmt: "v%u.4s, v%u.4s, v%u.s[%u]", mask: 0xFFE0CC00, val: 0xCE408000, nr: 3, rsh: [0, 5, 16, 0], imm_sh: 12, imm_bits: 2 },
    CEntry { mn: "sm3tt1b", fmt: "v%u.4s, v%u.4s, v%u.s[%u]", mask: 0xFFE0CC00, val: 0xCE408400, nr: 3, rsh: [0, 5, 16, 0], imm_sh: 12, imm_bits: 2 },
    CEntry { mn: "sm3tt2a", fmt: "v%u.4s, v%u.4s, v%u.s[%u]", mask: 0xFFE0CC00, val: 0xCE408800, nr: 3, rsh: [0, 5, 16, 0], imm_sh: 12, imm_bits: 2 },
    CEntry { mn: "sm3tt2b", fmt: "v%u.4s, v%u.4s, v%u.s[%u]", mask: 0xFFE0CC00, val: 0xCE408C00, nr: 3, rsh: [0, 5, 16, 0], imm_sh: 12, imm_bits: 2 },
    CEntry { mn: "sm3partw1", fmt: "v%u.4s, v%u.4s, v%u.4s", mask: 0xFFE0FC00, val: 0xCE60C000, nr: 3, rsh: [0, 5, 16, 0], imm_sh: 0, imm_bits: 0 },
    CEntry { mn: "sm3partw2", fmt: "v%u.4s, v%u.4s, v%u.4s", mask: 0xFFE0FC00, val: 0xCE60C400, nr: 3, rsh: [0, 5, 16, 0], imm_sh: 0, imm_bits: 0 },
    CEntry { mn: "sm4ekey", fmt: "v%u.4s, v%u.4s, v%u.4s", mask: 0xFFE0FC00, val: 0xCE60C800, nr: 3, rsh: [0, 5, 16, 0], imm_sh: 0, imm_bits: 0 },
    CEntry { mn: "sm4e", fmt: "v%u.4s, v%u.4s", mask: 0xFFFFFC00, val: 0xCEC08400, nr: 2, rsh: [0, 5, 0, 0], imm_sh: 0, imm_bits: 0 },
] }

fn enc_word(kind: u32, a: &[u64]) -> Result<Vec<u32>, String> {
    encode2(kind, a).map(|w| vec![w])
}

/// 对齐 C `a64_crypto_parse_fmt`: 去掉空格后逐字比对 fmt 与 rest,
/// `%u` 处读无符号十进制数, 填入 r[]; 末尾必须 k == nr + has_imm。
pub(crate) fn crypto_parse_fmt(fmt: &str, rest: &str, nr: usize, has_imm: bool) -> Option<Vec<u32>> {
    let f: Vec<u8> = fmt.as_bytes().iter().copied().filter(|&c| c != b' ').take(159).collect();
    let q: Vec<u8> = rest.as_bytes().iter().copied().filter(|&c| c != b' ').take(159).collect();
    let mut a = 0usize; let mut b = 0usize; let mut r: Vec<u32> = Vec::new();
    let want = nr + if has_imm { 1 } else { 0 };
    while a < f.len() {
        if a + 1 < f.len() && f[a] == b'%' && f[a+1] == b'u' {
            a += 2;
            let mut v: u64 = 0; let mut nd = 0;
            while b < q.len() && q[b].is_ascii_digit() {
                v = v.saturating_mul(10).saturating_add((q[b] - b'0') as u64).min(u64::MAX);
                b += 1; nd += 1;
                if nd > 20 { return None; }
            }
            if nd == 0 || r.len() >= want { return None; }
            r.push(v.min(u32::MAX as u64) as u32);
        } else {
            if b >= q.len() || f[a] != q[b] { return None; }
            a += 1; b += 1;
        }
    }
    if b == q.len() && r.len() == want { Some(r) } else { None }
}

fn crypto_find(mn: &str) -> Option<&'static CEntry> {
    crypto_table().iter().find(|o| o.mn == mn)
}

/// 第二片 4 组决策: rc=1 表示交回 C 前置链。
pub(crate) fn decide2(mn: &str, rest: &str) -> (i32, Vec<u32>, String) {
    /* ---- asm_abd (必须在 asm_fabd 之前, 业务链顺序) ---- */
    const ABD: [(&str, u64, u64); 4] = [("sabd",0,14),("uabd",1,14),("saba",0,15),("uaba",1,15)];
    if let Some((_, u, opc5)) = ABD.iter().find(|(n,_,_)| *n == mn) {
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
            Some(x) if x.1 != 3 => x,
            _ => return bad(format!("{}: 排列应为 8b/16b, 4h/8h, 2s/4s (size=11 官方 UNDEFINED)", mn)),
        };
        let w = (q << 30) | (*u as u32) << 29 | (0x0E << 24) | (size << 22) |
                (1 << 21) | (reg[2] << 16) | ((*opc5 as u32) << 11) |
                (1 << 10) | (reg[1] << 5) | reg[0];
        return hit(Ok(vec![w]));
    }
    /* ---- asm_fabd ---- */
    if mn == "fabd" {
        let tok = strtok_comma(rest, 3);
        if tok.len() != 3 { return bad("fabd: 需要 vD.T, vN.T, vM.T".into()); }
        /* phase36: 标量 fabd hN/sN/dN */
        if !tok[0].starts_with('v') {
            let mut reg = [0u32;3]; let mut arr = [String::new(),String::new(),String::new()];
            for k in 0..3 {
                let z = sf_parse_reg(&tok[k]);
                if z.is_none() || z.as_ref().unwrap().2 >= 0 ||
                   z.as_ref().unwrap().1.len() != 1 ||
                   !matches!(z.as_ref().unwrap().1.as_str(), "h"|"s"|"d") {
                    return bad(format!("fabd: 需要带排列的向量寄存器 '{}'", tok[k]));
                }
                reg[k] = z.as_ref().unwrap().0; arr[k] = z.unwrap().1;
            }
            if arr[0] != arr[1] || arr[0] != arr[2] { return bad("fabd: 三个操作数排列必须一致".into()); }
            let w = if arr[0] == "h" {
                0x7EC21400u32 | (reg[2]<<16) | (reg[1]<<5) | reg[0]
            } else {
                0x7EA0D400u32 | ((if arr[0] == "d" { 1u32 } else { 0 })<<22) |
                (reg[2]<<16) | (reg[1]<<5) | reg[0]
            };
            return hit(Ok(vec![w]));
        }
        let mut reg = [0u32;3]; let mut arr = [String::new(),String::new(),String::new()];
        for k in 0..3 {
            let z = sf_parse_reg(&tok[k]);
            if z.is_none() || !tok[k].starts_with('v') || z.as_ref().unwrap().2 >= 0 {
                return bad(format!("fabd: 需要带排列的向量寄存器 '{}'", tok[k]));
            }
            reg[k] = z.as_ref().unwrap().0; arr[k] = z.unwrap().1;
        }
        if arr[0] != arr[1] || arr[0] != arr[2] { return bad("fabd: 三个操作数排列必须一致".into()); }
        let (fp16, q, sz) = match arr[0].as_str() {
            "4h" => (true,0,0), "8h" => (true,1,0),
            "2s" => (false,0,0), "4s" => (false,1,0),
            "2d" => (false,1,1),
            _ => return bad("fabd: 排列应为 4h/8h, 2s/4s, 2d".into()),
        };
        let w = if fp16 {
            (q<<30) | (1<<29) | (0x0E<<24) | (3<<22) | (reg[2]<<16) |
            (0x05<<10) | (reg[1]<<5) | reg[0]
        } else {
            (q<<30) | (1<<29) | (0x0E<<24) | (1<<23) | (sz<<22) | (1<<21) |
            (reg[2]<<16) | (0x35<<10) | (reg[1]<<5) | reg[0]
        };
        return hit(Ok(vec![w]));
    }
    /* ---- asm_fp3 ---- */
    const FP3: [(&str, u64, u64); 4] = [("fmadd",0,0),("fmsub",0,1),("fnmadd",1,0),("fnmsub",1,1)];
    if let Some((_, neg, sub)) = FP3.iter().find(|(n,_,_)| *n == mn) {
        let tok = strtok_comma(rest, 4);
        if tok.len() != 4 || !matches!(tok[0].as_bytes().first(), Some(b's'|b'd'|b'h')) {
            return bad(format!("{}: 需要 4 个标量 FP 寄存器 sN/dN/hN", mn));
        }
        let mut reg = [0u32;4]; let mut c = [b'\0';4];
        for k in 0..4 {
            let z = sf_parse_reg(&tok[k]);
            if z.is_none() { return bad(format!("{}: bad operand '{}'", mn, tok[k])); }
            let z = z.unwrap(); reg[k] = z.0;
            c[k] = z.1.as_bytes().first().copied().unwrap_or(0);
        }
        let ftype = match c[0] { b's'=>0u64, b'd'=>1, b'h'=>3, _=>0xFF };
        for k in 1..4 {
            if c[k] != c[0] { return bad(format!("{}: 寄存器宽度不一致", mn)); }
        }
        // e_fma3(type,neg,Rm,sub,Ra,Rn,Rd) = kind 24
        return hit(enc_word(24, &[ftype, *neg, reg[2] as u64, *sub,
                                  reg[3] as u64, reg[1] as u64, reg[0] as u64]));
    }
    /* ---- asm_crypto ---- */
    if let Some(o) = crypto_find(mn) {
        let has_imm = o.imm_bits != 0;
        let r = match crypto_parse_fmt(o.fmt, rest, o.nr as usize, has_imm) {
            Some(x) => x,
            None => return bad(format!("{}: 操作数应为 {} (排列/立即数字段不符官方 Assembler Symbols)", mn, o.fmt)),
        };
        let mut w = o.val;
        for k in 0..o.nr as usize {
            if r[k] > 31 { return bad(format!("{}: 寄存器 v{} 超出 v0..v31", mn, r[k])); }
            w |= r[k] << o.rsh[k];
        }
        if has_imm {
            let lim = 1u32 << o.imm_bits;
            let v = r[o.nr as usize];
            if v >= lim { return bad(format!("{}: 立即数 #{} 超出 0..{}", mn, v, lim-1)); }
            w |= v << o.imm_sh;
        }
        return hit(Ok(vec![w]));
    }
    (1, vec![], String::new())
}

/// C ABI: SIMD/FP 前置组第二片决策。
/// # Safety
/// mn/rest 为 NUL 结尾 C 字符串; out 指向单个 UkRsInstrOut。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_asm_vprefix2(
    mn: *const c_char, rest: *const c_char, out: *mut UkRsInstrOut,
) -> c_int {
    catch_unwind(|| {
        if mn.is_null() || rest.is_null() || out.is_null() { return -99; }
        let m = match CStr::from_ptr(mn).to_str() { Ok(x) => x, Err(_) => return -99 };
        let r = match CStr::from_ptr(rest).to_str() { Ok(x) => x, Err(_) => return -99 };
        let (rc, ws, e) = decide2(m, r);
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
    fn table_size() { assert_eq!(crypto_table().len(), 31); }
    #[test]
    fn abd_ok() { assert_eq!(decide2("sabd","v0.8b, v1.8b, v2.8b").0, 0); }
    #[test]
    fn fabd_ok() { assert_eq!(decide2("fabd","v0.4h, v1.4h, v2.4h").0, 0); }
    #[test]
    fn fp3_ok() { assert_eq!(decide2("fmadd","s0, s1, s2, s3").0, 0); }
    #[test]
    fn crypto_ok() { assert_eq!(decide2("aese","v0.16b, v1.16b").0, 0); }
    #[test]
    fn crypto_imm() { assert_eq!(decide2("xar","v0.2d, v1.2d, v2.2d, #3").0, 0); }
    #[test]
    fn miss() { assert_eq!(decide2("zip1","v0.8b, v1.8b, v2.8b").0, 1); }
    #[test]
    fn fmt_match() {
        assert_eq!(crypto_parse_fmt("v%u.16b, v%u.16b","v0.16b, v1.16b",2,false), Some(vec![0,1]));
        assert_eq!(crypto_parse_fmt("v%u.16b, v%u.16b","v0.16b, v1.8b",2,false), None);
    }
}
