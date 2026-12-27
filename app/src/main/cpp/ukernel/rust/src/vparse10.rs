//! 阶段 2 第二十步: SIMD/FP 前置组第十片 (asm_simd_fp, 21/21 收官) 走 Rust。
//!
//! 最后一组 `asm_simd_fp` (356 行 / 17 个编码族 / 12 个 cls 分支) 的
//! 解析与决策搬进 Rust; C 包装 `asm_vprefix10_wrap` 只剩 `emit32`。
//! 复用 `enc2::encode2` 的 kind 26..40 与 30/31 (共 17 个), 9 张官方表
//! 由脚本从 C 源确定性生成; `sf_parse_reg`/`sf_arrange` 复用 vparse,
//! `cond_code`/`parse_expr` 复用 parse, `sf_fpimm`/`sf_imm8`/`c_g`
//! 复用 vparse9 (不复制实现)。
//!
//! 三份无共享实现:
//!   - C:      `asm_simd_fp_c` 真实发射
//!   - Rust:   `uk_rs_asm_vprefix10`
//!   - Python: `tools/rust_vprefix10_diff.py` 从 C 源独立解析 9 张表 +
//!             决策/编码/浮点展开模型

use std::ffi::{c_char, c_int, CStr};
use std::panic::catch_unwind;

use crate::instr::UkRsInstrOut;
use crate::enc2::encode2;
use crate::parse::{cond_code, parse_expr, Sym};
use crate::vparse::{bad, hit, parse_c_ulong, sf_arrange, sf_parse_reg};
use crate::vparse9::{c_g, sf_fpimm, sf_imm8};

#[derive(Clone, Copy)] pub struct ADV3 { pub n: &'static str, pub u: u32, pub op5: u32 }
fn adv3_ops() -> &'static [ADV3] { &[
    ADV3 { n: "add", u: 0, op5: 16 },
    ADV3 { n: "sub", u: 1, op5: 16 },
    ADV3 { n: "mla", u: 0, op5: 18 },
    ADV3 { n: "mls", u: 1, op5: 18 },
    ADV3 { n: "mul", u: 0, op5: 19 },
    ADV3 { n: "pmul", u: 1, op5: 19 },
] }
#[derive(Clone, Copy)] pub struct FP2 { pub n: &'static str, pub opc4: u32 }
fn fp2() -> &'static [FP2] { &[
    FP2 { n: "fmul", opc4: 0 },
    FP2 { n: "fdiv", opc4: 1 },
    FP2 { n: "fadd", opc4: 2 },
    FP2 { n: "fsub", opc4: 3 },
    FP2 { n: "fmax", opc4: 4 },
    FP2 { n: "fmin", opc4: 5 },
    FP2 { n: "fmaxnm", opc4: 6 },
    FP2 { n: "fminnm", opc4: 7 },
    FP2 { n: "fnmul", opc4: 8 },
] }
#[derive(Clone, Copy)] pub struct FP1 { pub n: &'static str, pub opc6: u32 }
fn fp1() -> &'static [FP1] { &[
    FP1 { n: "fmov", opc6: 0 },
    FP1 { n: "fabs", opc6: 1 },
    FP1 { n: "fneg", opc6: 2 },
    FP1 { n: "fsqrt", opc6: 3 },
] }
#[derive(Clone, Copy)] pub struct CVT { pub n: &'static str, pub opc3: u32, pub rmode: u32, pub to_fp: u32 }
fn cvt() -> &'static [CVT] { &[
    CVT { n: "scvtf", opc3: 2, rmode: 0, to_fp: 1 },
    CVT { n: "ucvtf", opc3: 3, rmode: 0, to_fp: 1 },
    CVT { n: "fcvtns", opc3: 0, rmode: 0, to_fp: 0 },
    CVT { n: "fcvtnu", opc3: 1, rmode: 0, to_fp: 0 },
    CVT { n: "fcvtps", opc3: 0, rmode: 1, to_fp: 0 },
    CVT { n: "fcvtpu", opc3: 1, rmode: 1, to_fp: 0 },
    CVT { n: "fcvtms", opc3: 0, rmode: 2, to_fp: 0 },
    CVT { n: "fcvtmu", opc3: 1, rmode: 2, to_fp: 0 },
    CVT { n: "fcvtzs", opc3: 0, rmode: 3, to_fp: 0 },
    CVT { n: "fcvtzu", opc3: 1, rmode: 3, to_fp: 0 },
    CVT { n: "fcvtas", opc3: 4, rmode: 0, to_fp: 0 },
    CVT { n: "fcvtau", opc3: 5, rmode: 0, to_fp: 0 },
] }
#[derive(Clone, Copy)] pub struct SHIMM { pub n: &'static str, pub u: u32, pub opc5: u32, pub right: u32 }
fn shimm_ops() -> &'static [SHIMM] { &[
    SHIMM { n: "sshr", u: 0, opc5: 0, right: 1 },
    SHIMM { n: "ushr", u: 1, opc5: 0, right: 1 },
    SHIMM { n: "ssra", u: 0, opc5: 2, right: 1 },
    SHIMM { n: "usra", u: 1, opc5: 2, right: 1 },
    SHIMM { n: "srshr", u: 0, opc5: 4, right: 1 },
    SHIMM { n: "urshr", u: 1, opc5: 4, right: 1 },
    SHIMM { n: "srsra", u: 0, opc5: 6, right: 1 },
    SHIMM { n: "ursra", u: 1, opc5: 6, right: 1 },
    SHIMM { n: "sri", u: 1, opc5: 8, right: 1 },
    SHIMM { n: "shl", u: 0, opc5: 10, right: 0 },
    SHIMM { n: "sli", u: 1, opc5: 10, right: 0 },
    SHIMM { n: "sqshlu", u: 1, opc5: 12, right: 0 },
    SHIMM { n: "sqshl", u: 0, opc5: 14, right: 0 },
    SHIMM { n: "uqshl", u: 1, opc5: 14, right: 0 },
] }
#[derive(Clone, Copy)] pub struct FPPAIR { pub n: &'static str, pub min: u32, pub opc: u32 }
fn fppair_ops() -> &'static [FPPAIR] { &[
    FPPAIR { n: "faddp", min: 0, opc: 13 },
    FPPAIR { n: "fmaxnmp", min: 0, opc: 12 },
    FPPAIR { n: "fminnmp", min: 1, opc: 12 },
    FPPAIR { n: "fmaxp", min: 0, opc: 15 },
    FPPAIR { n: "fminp", min: 1, opc: 15 },
] }
#[derive(Clone, Copy)] pub struct FP16RED { pub n: &'static str, pub min: u32, pub opc: u32 }
fn fp16red_ops() -> &'static [FP16RED] { &[
    FP16RED { n: "fmaxnmv", min: 0, opc: 12 },
    FP16RED { n: "fminnmv", min: 1, opc: 12 },
    FP16RED { n: "fmaxv", min: 0, opc: 15 },
    FP16RED { n: "fminv", min: 1, opc: 15 },
] }
#[derive(Clone, Copy)] pub struct FP16BE { pub n: &'static str, pub u: u32, pub opc: u32 }
fn fp16be_ops() -> &'static [FP16BE] { &[
    FP16BE { n: "fmla", u: 0, opc: 1 },
    FP16BE { n: "fmls", u: 0, opc: 5 },
    FP16BE { n: "fmul", u: 0, opc: 9 },
    FP16BE { n: "fmulx", u: 1, opc: 9 },
] }
#[derive(Clone, Copy)] pub struct FP16V { pub n: &'static str, pub a: u32, pub u: u32, pub opc: u32 }
fn fp16v_ops() -> &'static [FP16V] { &[
    FP16V { n: "fmaxnm", a: 0, u: 0, opc: 1 },
    FP16V { n: "fminnm", a: 0, u: 1, opc: 1 },
    FP16V { n: "fmla", a: 0, u: 0, opc: 3 },
    FP16V { n: "fmls", a: 0, u: 1, opc: 3 },
    FP16V { n: "fadd", a: 0, u: 0, opc: 5 },
    FP16V { n: "fsub", a: 0, u: 1, opc: 5 },
    FP16V { n: "fmulx", a: 0, u: 0, opc: 7 },
    FP16V { n: "fcmeq", a: 0, u: 0, opc: 9 },
    FP16V { n: "fmax", a: 0, u: 0, opc: 13 },
    FP16V { n: "fmin", a: 0, u: 1, opc: 13 },
    FP16V { n: "frecps", a: 0, u: 0, opc: 15 },
    FP16V { n: "frsqrts", a: 0, u: 1, opc: 15 },
    FP16V { n: "fmaxnmp", a: 1, u: 0, opc: 1 },
    FP16V { n: "fminnmp", a: 1, u: 1, opc: 1 },
    FP16V { n: "faddp", a: 1, u: 0, opc: 5 },
    FP16V { n: "fmul", a: 1, u: 0, opc: 7 },
    FP16V { n: "fcmge", a: 1, u: 0, opc: 9 },
    FP16V { n: "fcmgt", a: 1, u: 1, opc: 9 },
    FP16V { n: "fmaxp", a: 1, u: 0, opc: 13 },
    FP16V { n: "fminp", a: 1, u: 1, opc: 13 },
    FP16V { n: "fdiv", a: 1, u: 0, opc: 15 },
] }

fn encw(kind: u32, a: &[u64]) -> Result<Vec<u32>, String> { encode2(kind, a).map(|w| vec![w]) }
fn sf_ftype(c: u8) -> u32 { match c { b's' => 0, b'd' => 1, b'h' => 3, _ => 0xFF } }
fn sf_esz(t: u32) -> u32 { if t == 2 { 0 } else { 8u32 << (t ^ 2) } }
fn sf_fparr(a: &str) -> Option<(u32, u32)> {
    Some(match a { "2s" => (0,0), "4s" => (1,0), "2d" => (1,1), _ => return None })
}
/// C strtoul(tok+1,&ep,0) + *ep==0 (空串视为 0), sh>64 由调用方检查。
fn strtoul0(s: &str) -> Option<u64> {
    if s.is_empty() { return Some(0); }
    parse_c_ulong(s)
}
fn im5(idx: u32, esz: u32) -> u32 {
    let sh = match esz { 8 => 1, 16 => 2, 32 => 3, _ => 4 };
    (idx << sh) | (1u32 << (sh - 1))
}
fn strtok8(rest: &str) -> Vec<String> {
    let b = &rest.as_bytes()[..rest.len().min(2047)];
    let mut out = Vec::new(); let mut i = 0;
    while i < b.len() && out.len() < 8 {
        while i < b.len() && b[i] == b',' { i += 1; }
        if i >= b.len() { break; }
        let st = i;
        while i < b.len() && b[i] != b',' { i += 1; }
        out.push(String::from_utf8_lossy(&b[st..i]).trim_matches(|c: char| c.is_ascii_whitespace()).to_string());
    }
    out
}

/// 第十片决策: rc=1 表示交回 C 前置链 (仅剩尾部分派)。
pub(crate) fn decide10(mn: &str, rest: &str, syms: &[Sym], pass: i32) -> (i32, Vec<u32>, String) {
    let tok = strtok8(rest);
    let n = tok.len();
    if n == 0 { return (1, vec![], String::new()); }
    let vec = tok[0].starts_with('v');
    let t0 = |i: usize| -> u8 { tok[i].as_bytes().first().copied().unwrap_or(0) };

    /* 表查助记符 */
    let mut cls = 0u32; let mut opc = 0u32; let mut u_ = 0u32; let mut cvt_t = 0u32;
    let mut imm4 = 0u32; let mut shimm_idx: i32 = -1;
    if n == 3 && vec && tok[1].starts_with('v') && tok[2].starts_with('#') {
        for (k, o) in shimm_ops().iter().enumerate() {
            if o.n == mn { shimm_idx = k as i32; break; }
        }
    }
    if vec {
        for o in adv3_ops() {
            if o.n == mn { cls = 1; u_ = o.u; opc = o.op5; break; }
        }
    }
    if cls == 0 && mn == "fmov" && n == 2 {
        let ga = matches!(t0(0), b'w'|b'x'); let gb = matches!(t0(1), b'w'|b'x');
        let va = tok[0].starts_with('v') && tok[0].contains('[');
        let vb = tok[1].starts_with('v') && tok[1].contains('[');
        if ga || gb || va || vb { cls = 11; }
    }
    if cls == 0 && (mn == "ins" || mn == "umov" || mn == "smov") {
        cls = 3; imm4 = if mn == "ins" { 3 } else if mn == "smov" { 5 } else { 7 };
    } else if mn == "fcmp" || mn == "fcmpe" { cls = 8; }
    else if mn == "fcsel" { cls = 9; }
    else if mn == "fccmp" || mn == "fccmpe" { cls = 10; }
    else {
        for o in fp2() { if o.n == mn { cls = if vec { 2 } else { 4 }; opc = o.opc4; break; } }
        if cls == 0 { for o in fp1() { if o.n == mn { cls = 5; opc = o.opc6; break; } } }
        if cls == 0 { for o in cvt() { if o.n == mn {
            cls = 6; cvt_t = o.to_fp; opc = o.opc3 | (o.rmode << 8); break;
        } } }
    }
    if cls == 0 {
        for o in fp16v_ops() { if o.n == mn { cls = 12; break; } }
        if cls == 0 { for o in fp16red_ops() { if o.n == mn { cls = 12; break; } } }
    }
    if cls == 0 && shimm_idx < 0 { return (1, vec![], String::new()); }

    /* 操作数解析 (立即数/条件码稍后) */
    let mut reg = [0u32;8]; let mut arr = [String::new(),String::new(),String::new(),String::new(),
                                           String::new(),String::new(),String::new(),String::new()];
    let mut idx = [-1i32;8];
    for k in 0..n {
        if t0(k) == b'#' || cond_code(tok[k].as_bytes()) >= 0 { continue; }
        match sf_parse_reg(&tok[k]) {
            Some(z) => { reg[k] = z.0; arr[k] = z.1; idx[k] = z.2; }
            None => return bad(format!("{}: bad SIMD/FP operand '{}'", mn, tok[k])),
        }
    }
    let a0 = |k: usize| -> u8 { arr[k].as_bytes().first().copied().unwrap_or(0) };

    /* --- cls 11: FMOV (general) --- */
    if cls == 11 {
        let (fa, fb) = (a0(0), a0(1));
        let ga = matches!(fa, b'w'|b'x'); let gb = matches!(fb, b'w'|b'x');
        let va = tok[0].starts_with('v') && idx[0] >= 0 && arr[0] == "d";
        let vb = tok[1].starts_with('v') && idx[1] >= 0 && arr[1] == "d";
        let (sf2, opc3_2) = if ga && (matches!(fb, b's'|b'd'|b'h') || vb) {
            (if fa == b'x' { 1u32 } else { 0 }, 6u32)
        } else if gb && (matches!(fa, b's'|b'd'|b'h') || va) {
            (if fb == b'x' { 1u32 } else { 0 }, 7u32)
        } else {
            return bad(format!("fmov: 不支持的 general 操作数形式 '{}, {}'", tok[0], tok[1]));
        };
        let (type2, rmode2) = if opc3_2 == 6 && vb { (2u32, 1u32) }
            else if opc3_2 == 7 && va { (2u32, 1u32) }
            else { (sf_ftype(if opc3_2 == 6 { fb } else { fa }), 0u32) };
        if rmode2 == 1 {
            if sf2 == 0 || (if opc3_2 == 6 { idx[1] } else { idx[0] }) != 1 {
                return bad("fmov: D[1] 变体要求 X 寄存器与 vN.d[1] (官方)".to_string());
            }
        } else {
            let fltsz = if type2 == 0 { 32u32 } else if type2 == 1 { 64 } else if type2 == 3 { 16 } else { 0 };
            let intsz = if sf2 != 0 { 64u32 } else { 32 };
            if type2 == 0xFF || fltsz == 0 || (fltsz != 16 && fltsz != intsz) {
                return bad("fmov: fltsize/intsize 不匹配 (官方 UNDEFINED)".to_string());
            }
        }
        return hit(encw(36, &[sf2 as u64, type2 as u64, rmode2 as u64,
                              opc3_2 as u64, reg[1] as u64, reg[0] as u64]));
    }

    /* --- AdvSIMD shift by immediate --- */
    if shimm_idx >= 0 {
        let o = &shimm_ops()[shimm_idx as usize];
        let z = match sf_arrange(&arr[0]) { Some(x) => x, None => (0,0) };
        if sf_arrange(&arr[0]).is_none() || z.1 > 3 || arr[0] != arr[1] {
            return bad(format!("{}: 不支持或不一致的向量排列 '{}'", mn, arr[0]));
        }
        let (q, sz2) = z;
        let sh = match strtoul0(&tok[2][1..]) {
            Some(x) => x,
            None => return bad(format!("{}: 非法移位立即数 '{}'", mn, tok[2])),
        };
        if sh > 64 { return bad(format!("{}: 非法移位立即数 '{}'", mn, tok[2])); }
        let esize = 8u64 << sz2;
        let immval = if o.right != 0 {
            if sh < 1 || sh > esize { return bad(format!("{}: 右移量应为 1..{}", mn, esize)); }
            2*esize - sh
        } else {
            if sh >= esize { return bad(format!("{}: 左移量应为 0..{}", mn, esize - 1)); }
            esize + sh
        };
        if ((immval >> 3) & 8) != 0 && q == 0 {
            return bad(format!("{}: immh<3>::Q=='10' 官方 RESERVED (2D 需 Q=1)", mn));
        }
        return hit(encw(30, &[q as u64, o.u as u64, (immval >> 3) as u64, (immval & 7) as u64,
                              o.opc5 as u64, reg[1] as u64, reg[0] as u64]));
    }

    /* --- FP across lanes / 标量 pairwise 缩减 --- */
    if n == 2 && matches!(t0(0), b'h'|b's'|b'd') && tok[1].starts_with('v') {
        for o in fppair_ops() {
            if o.n == mn {
                let (uu, sz) = if a0(0) == b'h' && arr[1] == "2h" { (0u32, 0u32) }
                    else if a0(0) == b's' && arr[1] == "2s" { (1, 0) }
                    else if a0(0) == b'd' && arr[1] == "2d" { (1, 1) }
                    else { return bad(format!("{}: 标量 pairwise 应为 hN,vN.2h | sN,vN.2s | dN,vN.2d", mn)); };
                return hit(encw(40, &[uu as u64, sz as u64, o.min as u64, o.opc as u64,
                                      reg[1] as u64, reg[0] as u64]));
            }
        }
        for o in fp16red_ops() {
            if o.n == mn {
                let (q, uu) = if a0(0) == b'h' {
                    if arr[1] != "4h" && arr[1] != "8h" {
                        return bad(format!("{}: H across 缩减源应为 vN.4h/8h", mn));
                    }
                    (if arr[1] == "8h" { 1u32 } else { 0 }, 0u32)
                } else if a0(0) == b's' {
                    if arr[1] != "4s" {
                        return bad(format!("{}: S across 缩减源应为 vN.4s (官方 sz::Q=='01')", mn));
                    }
                    (1u32, 1u32)
                } else {
                    return bad(format!("{}: across 缩减目标应为 hN/sN (D 变体官方 UNDEFINED)", mn));
                };
                return hit(encw(39, &[q as u64, uu as u64, o.min as u64, o.opc as u64,
                                      reg[1] as u64, reg[0] as u64]));
            }
        }
    }

    /* --- FEAT_FP16 by element --- */
    if n == 3 && tok[2].starts_with('v') && idx[2] >= 0 && arr[2] == "h" {
        for o in fp16be_ops() {
            if o.n == mn {
                let scalar = tok[0].starts_with('h'); let mut q = 0u32;
                if scalar {
                    if a0(0) != b'h' || a0(1) != b'h' {
                        return bad(format!("{}: 标量 by-element 应为 hN, hN, vM.h[index]", mn));
                    }
                } else {
                    if !vec || arr[0] != arr[1] || (arr[0] != "4h" && arr[0] != "8h") {
                        return bad(format!("{}: 向量 by-element 排列应一致的 4h/8h", mn));
                    }
                    q = if arr[0] == "8h" { 1 } else { 0 };
                }
                if reg[2] > 15 {
                    return bad(format!("{}: half 变体 Vm 应在 V0..V15 (官方 Rm 字段约束)", mn));
                }
                if idx[2] > 7 {
                    return bad(format!("{}: half 变体元素索引应在 0..7 (H:L:M)", mn));
                }
                return hit(encw(38, &[scalar as u64, q as u64, o.u as u64, o.opc as u64,
                                      idx[2] as u64, reg[2] as u64, reg[1] as u64, reg[0] as u64]));
            }
        }
    }

    /* --- FEAT_FP16 three same --- */
    if vec && n == 3 && (arr[0] == "4h" || arr[0] == "8h") {
        let q = if arr[0] == "8h" { 1u32 } else { 0 };
        for o in fp16v_ops() {
            if o.n == mn {
                if arr[0] != arr[1] || arr[0] != arr[2] {
                    return bad(format!("{}: FP16 向量排列必须一致", mn));
                }
                return hit(encw(37, &[q as u64, o.a as u64, o.u as u64, o.opc as u64,
                                      reg[2] as u64, reg[1] as u64, reg[0] as u64]));
            }
        }
    }

    /* --- FMOV (scalar, immediate) --- */
    if cls == 5 && n == 2 && tok[1].starts_with('#') {
        let val = match sf_fpimm(&tok[1]) {
            Some(x) => x,
            None => return bad(format!("fmov: bad floating-point immediate '{}'", tok[1])),
        };
        if !matches!(a0(0), b's'|b'd'|b'h') { return bad("fmov: 目标应为 sN/dN/hN".to_string()); }
        let type_ = sf_ftype(a0(0));
        let imm8 = match sf_imm8(val, sf_esz(type_)) {
            Some(x) => x,
            None => return bad(format!("fmov: #{} 不是 AArch64 可编码的浮点立即数 (VFPExpandImm)", c_g(val))),
        };
        return hit(encw(26, &[type_ as u64, imm8 as u64, reg[0] as u64]));
    }

    /* --- FCMP / FCMPE --- */
    if cls == 8 {
        let op = if mn == "fcmpe" { 1u32 } else { 0 }; let mut zero = 0u32; let mut rm = 0u32;
        if n != 2 { return bad(format!("{}: 需要 2 个操作数", mn)); }
        if !matches!(a0(0), b's'|b'd'|b'h') { return bad(format!("{}: 第一个操作数应为 sN/dN/hN", mn)); }
        let type_ = sf_ftype(a0(0));
        if tok[1].starts_with('#') {
            let zv = sf_fpimm(&tok[1]);
            if zv != Some(0.0) { return bad(format!("{}: 立即数只支持 #0.0", mn)); }
            zero = 1;
        } else {
            if a0(1) != a0(0) { return bad(format!("{}: 寄存器宽度不一致", mn)); }
            rm = reg[1];
        }
        return hit(encw(27, &[type_ as u64, rm as u64, reg[0] as u64, op as u64, zero as u64]));
    }

    /* --- FCSEL / FCCMP(E) --- */
    if cls == 9 || cls == 10 {
        let cc = cond_code(tok[n-1].as_bytes());
        if n < 3 || cc < 0 { return bad(format!("{}: 需要条件码作为最后一个操作数", mn)); }
        if !matches!(a0(0), b's'|b'd'|b'h') { return bad(format!("{}: 第一个操作数应为 sN/dN/hN", mn)); }
        let type_ = sf_ftype(a0(0));
        if cls == 9 {
            if n != 4 { return bad("fcsel: 语法应为 sN|dN, sN|dN, sN|dN, cond".to_string()); }
            if a0(1) != a0(0) || a0(2) != a0(0) { return bad("fcsel: 寄存器宽度不一致".to_string()); }
            return hit(encw(28, &[type_ as u64, reg[2] as u64, cc as u64,
                                  reg[1] as u64, reg[0] as u64]));
        }
        if n != 4 || !tok[2].starts_with('#') {
            return bad(format!("{}: 语法应为 sN|dN, sN|dN, #nzcv, cond", mn));
        }
        let nz = parse_expr(&tok[2], syms, pass);
        if nz.is_none() || nz.unwrap() > 15 { return bad(format!("{}: nzcv 应在 0..15", mn)); }
        if a0(1) != a0(0) { return bad(format!("{}: 寄存器宽度不一致", mn)); }
        return hit(encw(29, &[type_ as u64, reg[1] as u64, cc as u64, reg[0] as u64,
                              (mn == "fccmpe") as u64, nz.unwrap()]));
    }

    /* --- 向量整数/FP three same --- */
    if cls == 1 || cls == 2 {
        if n != 3 || !tok[0].starts_with('v') || !tok[1].starts_with('v') || !tok[2].starts_with('v') {
            return bad(format!("{}: 需要 3 个向量操作数", mn));
        }
        let z = if cls == 1 { sf_arrange(&arr[0]) } else { sf_fparr(&arr[0]) };
        let (q, sz) = match z { Some(x) => x, None => (0,0) };
        if z.is_none() || arr[0] != arr[1] || arr[0] != arr[2] {
            return bad(format!("{}: 不支持或非法的向量排列 '{}'", mn, arr[0]));
        }
        if cls == 1 {
            if sz == 3 && opc != 16 { return bad(format!("{}: 整数乘加/乘 size=11 官方 RESERVED", mn)); }
            if opc == 19 && u_ != 0 && sz != 0 { return bad(format!("{}: PMUL 仅支持 8B/16B (官方 size=00)", mn)); }
            return hit(encw(31, &[q as u64, u_ as u64, sz as u64, opc as u64,
                                  reg[2] as u64, reg[1] as u64, reg[0] as u64]));
        }
        return hit(encw(32, &[q as u64, (mn == "fsub") as u64, sz as u64,
                              reg[2] as u64, reg[1] as u64, reg[0] as u64]));
    }

    /* --- Advanced SIMD copy: INS / SMOV / UMOV --- */
    if cls == 3 {
        if n != 2 { return bad(format!("{}: 需要 2 个操作数", mn)); }
        let (q, esz, mi) = if imm4 == 3 {
            if !tok[0].starts_with('v') || idx[0] < 0 {
                return bad("ins: 需要带 lane 索引的向量目标".to_string());
            }
            let el = a0(0);
            if !matches!(el, b'b'|b'h'|b's'|b'd') { return bad("ins: 排列应为 b/h/s/d 元素".to_string()); }
            if (el == b'd' && t0(1) != b'x') || (el != b'd' && t0(1) != b'w') {
                return bad("ins: D 元素用 x 源, B/H/S 元素用 w 源".to_string());
            }
            let esz = if el == b'b' { 8u32 } else if el == b'h' { 16 } else if el == b's' { 32 } else { 64 };
            if idx[0] as u32 > 128/esz - 1 { return bad("ins: lane 索引越界".to_string()); }
            (1u32, esz, idx[0] as u32)
        } else {
            if !tok[1].starts_with('v') || idx[1] < 0 || !matches!(t0(0), b'w'|b'x') {
                return bad(format!("{}: 语法应为 wN|xN, vN.T[idx]", mn));
            }
            let q = if t0(0) == b'x' { 1u32 } else { 0 };
            let el = a0(1);
            if !matches!(el, b'b'|b'h'|b's'|b'd') { return bad(format!("{}: 排列应为 b/h/s/d 元素", mn)); }
            if el == b'd' && q == 0 { return bad(format!("{}: D 元素要求 Xd", mn)); }
            let esz = if el == b'b' { 8u32 } else if el == b'h' { 16 } else if el == b's' { 32 } else { 64 };
            if idx[1] as u32 > 128/esz - 1 { return bad(format!("{}: lane 索引越界", mn)); }
            (q, esz, idx[1] as u32)
        };
        return hit(encw(33, &[q as u64, im5(mi, esz) as u64, imm4 as u64,
                              reg[1] as u64, reg[0] as u64]));
    }

    /* --- 标量 FP 2-source / 1-source --- */
    if cls == 4 || cls == 5 {
        let need = if cls == 4 { 3usize } else { 2 };
        if n != need { return bad(format!("{}: 操作数个数不对", mn)); }
        if !matches!(a0(0), b's'|b'd'|b'h') { return bad(format!("{}: 需要标量 FP 寄存器 sN/dN/hN", mn)); }
        let type_ = sf_ftype(a0(0));
        for i in 1..need {
            if a0(i) != a0(0) { return bad(format!("{}: FP 寄存器宽度不一致", mn)); }
        }
        if cls == 4 {
            return hit(encw(34, &[type_ as u64, reg[2] as u64, opc as u64,
                                  reg[1] as u64, reg[0] as u64]));
        }
        return hit(encw(35, &[type_ as u64, opc as u64, reg[1] as u64, reg[0] as u64]));
    }

    /* --- FP <-> 整数转换 --- */
    if cls == 6 {
        let opc3 = opc & 7; let rmode = opc >> 8;
        if n != 2 { return bad(format!("{}: 需要 2 个操作数", mn)); }
        let (sf, type_) = if cvt_t != 0 {
            if !matches!(a0(0), b's'|b'd'|b'h') { return bad(format!("{}: 目标应为 sN/dN/hN", mn)); }
            if !matches!(a0(1), b'w'|b'x') { return bad(format!("{}: 源应为 wN/xN", mn)); }
            (if a0(1) == b'x' { 1u32 } else { 0 }, sf_ftype(a0(0)))
        } else {
            if !matches!(a0(0), b'w'|b'x') { return bad(format!("{}: 目标应为 wN/xN", mn)); }
            if !matches!(a0(1), b's'|b'd'|b'h') { return bad(format!("{}: 源应为 sN/dN/hN", mn)); }
            (if a0(0) == b'x' { 1u32 } else { 0 }, sf_ftype(a0(1)))
        };
        return hit(encw(36, &[sf as u64, type_ as u64, rmode as u64, opc3 as u64,
                              reg[1] as u64, reg[0] as u64]));
    }
    (1, vec![], String::new())
}

/// C ABI: SIMD/FP 前置组第十片决策 (额外携带符号表供 fccmp 的 parse_expr)。
/// # Safety
/// mn/rest 为 NUL 结尾 C 字符串; nm/vl 指向 nsym 个并行元素; out 指向单个 UkRsInstrOut。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_asm_vprefix10(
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
        let (rc, ws, e) = decide10(m, r, &syms, pass);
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
        assert_eq!(adv3_ops().len(), 6); assert_eq!(fp2().len(), 9);
        assert_eq!(fp1().len(), 4); assert_eq!(cvt().len(), 12);
        assert_eq!(shimm_ops().len(), 14); assert_eq!(fppair_ops().len(), 5);
        assert_eq!(fp16red_ops().len(), 4); assert_eq!(fp16be_ops().len(), 4);
        assert_eq!(fp16v_ops().len(), 21);
    }
    #[test]
    fn three_same() { assert_eq!(decide10("add","v0.8b, v1.8b, v2.8b", &[], 2).0, 0); }
    #[test]
    fn fp2_ok() { assert_eq!(decide10("fadd","s0, s1, s2", &[], 2).0, 0); }
    #[test]
    fn shift_ok() { assert_eq!(decide10("sshr","v0.8b, v1.8b, #1", &[], 2).0, 0); }
    #[test]
    fn miss() { assert_eq!(decide10("zzz","s0, s1", &[], 2).0, 1); }
}
