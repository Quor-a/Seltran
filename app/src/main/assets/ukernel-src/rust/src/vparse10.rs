//! 阶段 2 第二十步: SIMD/FP 前置组第十片 (asm_simd_fp, 21/21 收官) 走 Rust。
//!
//! 最后一组 `asm_simd_fp` (356 行 / 17 个编码族 / 12 个 cls 分支) 的
//! 解析与决策搬进 Rust; C 包装 `asm_vprefix10_wrap` 只剩 `emit32`。
//! 复用 `enc2::encode2` 的 kind 26..40 与 30/31 (共 17 个), 10 张官方表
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

#[derive(Clone, Copy)] pub struct ADV3 { pub n: &'static str, pub u: u32, pub op5: u32, pub sub: u32 }
fn adv3_ops() -> &'static [ADV3] { &[
    ADV3 { n: "shadd", u: 0, op5: 0, sub: 0 }, ADV3 { n: "uhadd", u: 1, op5: 0, sub: 0 },
    ADV3 { n: "sqadd", u: 0, op5: 1, sub: 0 }, ADV3 { n: "uqadd", u: 1, op5: 1, sub: 0 },
    ADV3 { n: "srhadd", u: 0, op5: 2, sub: 0 }, ADV3 { n: "urhadd", u: 1, op5: 2, sub: 0 },
    ADV3 { n: "and", u: 0, op5: 3, sub: 0 }, ADV3 { n: "bic", u: 0, op5: 3, sub: 1 },
    ADV3 { n: "orr", u: 0, op5: 3, sub: 2 }, ADV3 { n: "orn", u: 0, op5: 3, sub: 3 },
    ADV3 { n: "eor", u: 1, op5: 3, sub: 0 }, ADV3 { n: "bsl", u: 1, op5: 3, sub: 1 },
    ADV3 { n: "bit", u: 1, op5: 3, sub: 2 }, ADV3 { n: "bif", u: 1, op5: 3, sub: 3 },
    ADV3 { n: "shsub", u: 0, op5: 4, sub: 0 }, ADV3 { n: "uhsub", u: 1, op5: 4, sub: 0 },
    ADV3 { n: "sqsub", u: 0, op5: 5, sub: 0 }, ADV3 { n: "uqsub", u: 1, op5: 5, sub: 0 },
    ADV3 { n: "cmgt", u: 0, op5: 6, sub: 0 }, ADV3 { n: "cmhi", u: 1, op5: 6, sub: 0 },
    ADV3 { n: "cmge", u: 0, op5: 7, sub: 0 }, ADV3 { n: "cmhs", u: 1, op5: 7, sub: 0 },
    ADV3 { n: "sshl", u: 0, op5: 8, sub: 0 }, ADV3 { n: "ushl", u: 1, op5: 8, sub: 0 },
    ADV3 { n: "sqshl", u: 0, op5: 9, sub: 0 }, ADV3 { n: "uqshl", u: 1, op5: 9, sub: 0 },
    ADV3 { n: "srshl", u: 0, op5: 10, sub: 0 }, ADV3 { n: "urshl", u: 1, op5: 10, sub: 0 },
    ADV3 { n: "sqrshl", u: 0, op5: 11, sub: 0 }, ADV3 { n: "uqrshl", u: 1, op5: 11, sub: 0 },
    ADV3 { n: "smax", u: 0, op5: 12, sub: 0 }, ADV3 { n: "umax", u: 1, op5: 12, sub: 0 },
    ADV3 { n: "smin", u: 0, op5: 13, sub: 0 }, ADV3 { n: "umin", u: 1, op5: 13, sub: 0 },
    ADV3 { n: "sabd", u: 0, op5: 14, sub: 0 }, ADV3 { n: "uabd", u: 1, op5: 14, sub: 0 },
    ADV3 { n: "saba", u: 0, op5: 15, sub: 0 }, ADV3 { n: "uaba", u: 1, op5: 15, sub: 0 },
    ADV3 { n: "add", u: 0, op5: 16, sub: 0 }, ADV3 { n: "sub", u: 1, op5: 16, sub: 0 },
    ADV3 { n: "cmtst", u: 0, op5: 17, sub: 0 }, ADV3 { n: "cmeq", u: 1, op5: 17, sub: 0 },
    ADV3 { n: "mla", u: 0, op5: 18, sub: 0 }, ADV3 { n: "mls", u: 1, op5: 18, sub: 0 },
    ADV3 { n: "mul", u: 0, op5: 19, sub: 0 }, ADV3 { n: "pmul", u: 1, op5: 19, sub: 0 },
    ADV3 { n: "sqdmulh", u: 0, op5: 22, sub: 0 }, ADV3 { n: "sqrdmulh", u: 1, op5: 22, sub: 0 },
    // ADDP 同族 FIX3: SQRDMLAH/SH 向量非索引形镜像 C adv3 (FIX2);
    // sub=1 标记 bit21=0 类 (op5=16|17/U=1), 仅 4h/8h/2s/4s。
    ADV3 { n: "sqrdmlah", u: 1, op5: 16, sub: 1 }, ADV3 { n: "sqrdmlsh", u: 1, op5: 17, sub: 1 },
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
    FP1 { n: "frintn", opc6: 8 },
    FP1 { n: "frintp", opc6: 9 },
    FP1 { n: "frintm", opc6: 10 },
    FP1 { n: "frintz", opc6: 11 },
    FP1 { n: "frinta", opc6: 12 },
    FP1 { n: "frintx", opc6: 14 },
    FP1 { n: "frinti", opc6: 15 },
] }
#[derive(Clone, Copy)] pub struct FPVEC { pub n: &'static str, pub u: u32, pub b23: u32, pub opc5: u32 }
fn fpvec_ops() -> &'static [FPVEC] { &[
    FPVEC { n: "fadd", u: 0, b23: 0, opc5: 26 },
    FPVEC { n: "fsub", u: 0, b23: 1, opc5: 26 },
    FPVEC { n: "faddp", u: 1, b23: 0, opc5: 26 },
    FPVEC { n: "fmul", u: 1, b23: 0, opc5: 27 },
    FPVEC { n: "fmulx", u: 0, b23: 0, opc5: 27 },
    FPVEC { n: "famax", u: 0, b23: 1, opc5: 27 }, /* FIX4 mirror C phase50 FEAT_FAMINMAX */
    FPVEC { n: "famin", u: 1, b23: 1, opc5: 27 },
    FPVEC { n: "fmla", u: 0, b23: 0, opc5: 25 },
    FPVEC { n: "fmls", u: 0, b23: 1, opc5: 25 },
    FPVEC { n: "fdiv", u: 1, b23: 0, opc5: 31 },
    FPVEC { n: "fmax", u: 0, b23: 0, opc5: 30 },
    FPVEC { n: "fmin", u: 0, b23: 1, opc5: 30 },
    FPVEC { n: "fmaxp", u: 1, b23: 0, opc5: 30 },
    FPVEC { n: "fminp", u: 1, b23: 1, opc5: 30 },
    FPVEC { n: "fmaxnm", u: 0, b23: 0, opc5: 24 },
    FPVEC { n: "fminnm", u: 0, b23: 1, opc5: 24 },
    FPVEC { n: "fmaxnmp", u: 1, b23: 0, opc5: 24 },
    FPVEC { n: "fminnmp", u: 1, b23: 1, opc5: 24 },
    FPVEC { n: "fcmeq", u: 0, b23: 0, opc5: 28 },
    FPVEC { n: "fcmge", u: 1, b23: 0, opc5: 28 },
    FPVEC { n: "fcmgt", u: 1, b23: 1, opc5: 28 },
    FPVEC { n: "facge", u: 1, b23: 0, opc5: 29 },
    FPVEC { n: "facgt", u: 1, b23: 1, opc5: 29 },
    FPVEC { n: "frecps", u: 0, b23: 0, opc5: 31 },
    FPVEC { n: "frsqrts", u: 0, b23: 1, opc5: 31 },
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
    SHIMM { n: "scvtf", u: 0, opc5: 28, right: 2 },
    SHIMM { n: "ucvtf", u: 1, opc5: 28, right: 2 },
    SHIMM { n: "fcvtzs", u: 0, opc5: 31, right: 2 },
    SHIMM { n: "fcvtzu", u: 1, opc5: 31, right: 2 },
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
    FP16V { n: "facge", a: 1, u: 0, opc: 11 },
    FP16V { n: "facgt", a: 1, u: 1, opc: 11 },
    FP16V { n: "famax", a: 0, u: 1, opc: 7 }, /* FIX4 mirror C phase50 FEAT_FAMINMAX */
    FP16V { n: "famin", a: 1, u: 1, opc: 7 },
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
    let mut adv3_sub = 0u32;
    let mut imm4 = 0u32; let mut shimm_idx: i32 = -1;
    if n == 3 && tok[2].starts_with('#') &&
        ((vec && tok[1].starts_with('v')) ||
         (!vec && matches!(t0(0), b'b'|b'h'|b's'|b'd'))) {
        for (k, o) in shimm_ops().iter().enumerate() {
            if o.n == mn { shimm_idx = k as i32; break; }
        }
    }
    if vec {
        for o in adv3_ops() {
            if o.n == mn { cls = 1; u_ = o.u; opc = o.op5; adv3_sub = o.sub; break; }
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
    } else if cls == 0 && mn == "mov" && n == 2 &&
              ((tok[0].starts_with('v') && tok[0].contains('[') &&
                matches!(t0(1), b'w'|b'x')) ||
               (matches!(t0(0), b'w'|b'x') &&
                tok[1].starts_with('v') && tok[1].contains('['))) {
        /* MOV lane 别名: mov vN.T[i], wN = INS; mov wN, vN.s[i] /
         * mov xN, vN.d[i] = UMOV; B/H 元素到 GPR 无 MOV 别名。 */
        cls = 3;
        imm4 = if tok[0].starts_with('v') { 3 } else { 7 };
        if imm4 == 7 && !tok[1].contains(".s[") && !tok[1].contains(".d[") {
            return bad("mov: B/H lane 到 GPR 无 MOV 别名, 请用 umov".to_string());
        }
    } else if cls == 0 && mn == "mov" && n == 2 &&
              matches!(t0(0), b'b'|b'h'|b's'|b'd') &&
              tok[1].starts_with('v') && tok[1].contains('[') {
        cls = 3; imm4 = 17;          /* mov 标量别名 = 标量 DUP (element) */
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
    if cls == 0 && (mn == "frecpe" || mn == "frsqrte") && !vec { cls = 15; }
    if cls == 0 && mn == "fcvt" { cls = 13; }
    if cls == 0 && mn == "fcvtxn" { cls = 14; }
    if cls == 0 {
        for o in fp16v_ops() { if o.n == mn { cls = 12; break; } }
        if cls == 0 { for o in fp16red_ops() { if o.n == mn { cls = 12; break; } } }
    }
    if cls == 0 && vec {
        for o in fpvec_ops() { if o.n == mn { cls = 16; break; } }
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
        if !vec {                       /* 标量形 (phase34) */
            if arr[0] != arr[1] || arr[0].len() != 1 {
                return bad(format!("{}: 标量形寄存器应同宽 '{}, {}'", mn, tok[0], tok[1]));
            }
            let esize = match a0(0) { b'b' => 8u64, b'h' => 16, b's' => 32, _ => 64 };
            if o.opc5 <= 10 && esize != 64 {
                return bad(format!("{}: 标量 core 形仅 dN (官方)", mn));
            }
            if o.right == 2 && esize < 16 {
                return bad(format!("{}: 定点转换标量形应为 hN/sN/dN", mn));
            }
            let sh = match strtoul0(&tok[2][1..]) {
                Some(x) => x,
                None => return bad(format!("{}: 非法移位立即数 '{}'", mn, tok[2])),
            };
            if sh > 64 { return bad(format!("{}: 非法移位立即数 '{}'", mn, tok[2])); }
            let immval = if o.right != 0 {
                if sh < 1 || sh > esize { return bad(format!("{}: 右移量应为 1..{}", mn, esize)); }
                2*esize - sh
            } else {
                if sh >= esize { return bad(format!("{}: 左移量应为 0..{}", mn, esize - 1)); }
                esize + sh
            };
            return hit(encw(30, &[1, o.u as u64, (immval >> 3) as u64, (immval & 7) as u64,
                                  o.opc5 as u64, reg[1] as u64, reg[0] as u64])
                       .map(|v| vec![v[0] | (1u32 << 28)]));
        }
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
        if o.right == 2 && esize < 16 {
            return bad(format!("{}: 定点转换排列应为 4h/8h/2s/4s/2d", mn));
        }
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

    /* --- S/D by element (向量 2s/4s/2d / 标量 sN/dN 变索引) --- */
    if n == 3 && tok[2].starts_with('v') && idx[2] >= 0 &&
       (arr[2] == "s" || arr[2] == "d") &&
       matches!(mn, "fmla" | "fmls" | "fmul" | "fmulx") {
        let is_d = arr[2] == "d";
        let (scalar, q) = if tok[0].starts_with('v') {
            if arr[0] != arr[1] ||
               (if is_d { arr[0] != "2d" } else { arr[0] != "2s" && arr[0] != "4s" }) {
                return bad(format!("{}: by-element 排列应一致的 {}", mn,
                                   if is_d { "2d" } else { "2s/4s" }));
            }
            (false, if arr[0] != "2s" { 1u32 } else { 0 })
        } else {
            if a0(0) != a0(2) || a0(1) != a0(2) || arr[0].len() > 1 || arr[1].len() > 1 {
                return bad(format!("{}: 标量 by-element 操作数宽度须一致", mn));
            }
            (true, 0u32)
        };
        if idx[2] as u32 > if is_d { 1 } else { 3 } {
            return bad(format!("{}: 元素索引越界", mn));
        }
        let opc4 = if mn == "fmla" { 1u32 } else if mn == "fmls" { 5 } else { 9 };
        let uu = if mn == "fmulx" { 1u32 } else { 0 };
        let h = if is_d { idx[2] as u32 } else { (idx[2] as u32) >> 1 };
        let l = if is_d { 0u32 } else { (idx[2] as u32) & 1 };
        let m = reg[2] >> 4;
        let w = (if scalar { 0x5F000000u32 } else { 0x0F000000u32 }) |
                (q << 30) | (uu << 29) | ((if is_d { 3u32 } else { 2 }) << 22) |
                (l << 21) | (m << 20) | ((reg[2] & 15) << 16) |
                (opc4 << 12) | (h << 11) | (reg[1] << 5) | reg[0];
        return hit(Ok(vec![w]));
    }

    /* --- S/D 向量 FP three-same (2s/4s/2d) --- */
    if vec && n == 3 && matches!(arr[0].as_str(), "2s" | "4s" | "2d") {
        let mut found = None;
        for o in fpvec_ops() { if o.n == mn { found = Some(o); break; } }
        if let Some(o) = found {
            let qv = if arr[0] != "2s" { 1u32 } else { 0 };
            let szv = if arr[0] == "2d" { 1u32 } else { 0 };
            if arr[0] != arr[1] || arr[0] != arr[2] {
                return bad(format!("{}: 向量 FP 排列必须一致", mn));
            }
            let w = (qv << 30) | (o.u << 29) | 0x0E200000u32 |
                    (o.b23 << 23) | (szv << 22) | (1 << 21) |
                    (reg[2] << 16) | (o.opc5 << 11) | (1 << 10) |
                    (reg[1] << 5) | reg[0];
            return hit(Ok(vec![w]));
        }
        if mn == "fnmul" {
            return bad("fnmul: 无向量形式 (官方仅标量)".to_string());
        }
    }

    /* --- phase36: 标量 FP three-same hN/sN/dN (官方九形子集) --- */
    if !vec && n == 3 &&
       matches!(mn, "fcmeq" | "fcmge" | "fcmgt" | "facge" | "facgt" |
                    "fmulx" | "frecps" | "frsqrts") {
        if arr[0].len() != 1 || arr[0] != arr[1] || arr[0] != arr[2] ||
           !matches!(a0(0), b'h'|b's'|b'd') ||
           idx[0] >= 0 || idx[1] >= 0 || idx[2] >= 0 {
            return bad(format!("{}: 标量 three-same 应为同宽 hN/sN/dN 三操作数", mn));
        }
        if arr[0] == "h" {
            for o in fp16v_ops() {
                if o.n == mn {
                    let w = (o.a << 29) | 0x5E400000u32 | (o.u << 23) |
                            (reg[2] << 16) | (o.opc << 10) |
                            (reg[1] << 5) | reg[0];
                    return hit(Ok(vec![w]));
                }
            }
        }
        for o in fpvec_ops() {
            if o.n == mn {
                let w = (o.u << 29) | 0x5E200000u32 | (o.b23 << 23) |
                        ((if arr[0] == "d" { 1u32 } else { 0 }) << 22) |
                        (1 << 21) | (reg[2] << 16) | (o.opc5 << 11) |
                        (1 << 10) | (reg[1] << 5) | reg[0];
                return hit(Ok(vec![w]));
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
            if opc == 3 {
                if sz != 0 { return bad(format!("{}: 逻辑组排列仅 8B/16B (官方)", mn)); }
                return hit(encw(31, &[q as u64, u_ as u64, adv3_sub as u64, 3,
                                      reg[2] as u64, reg[1] as u64, reg[0] as u64]));
            }
            if sz == 3 && !(opc == 1 || opc == 5 || (6..=11).contains(&opc) ||
                            opc == 16 || opc == 17) {
                return bad(format!("{}: size=11 (2D) 官方 RESERVED", mn));
            }
            if opc == 22 && sz != 1 && sz != 2 {
                return bad(format!("{}: SQDMULH/SQRDMULH 仅 4H/8H/2S/4S (官方 size=01/10)", mn));
            }
            if opc == 19 && u_ != 0 && sz != 0 { return bad(format!("{}: PMUL 仅支持 8B/16B (官方 size=00)", mn)); }
            if adv3_sub == 1 {    /* SQRDMLAH/SH bit21=0 类, 同 C */
                if sz != 1 && sz != 2 {
                    return bad(format!("{}: 仅 4H/8H/2S/4S (官方 size=01/10)", mn));
                }
                return hit(Ok(vec![(q << 30) | (1u32 << 29) | (0x0Eu32 << 24) |
                                   (sz << 22) | (reg[2] << 16) |
                                   (opc << 11) | (1u32 << 10) |
                                   (reg[1] << 5) | reg[0]]));
            }
            return hit(encw(31, &[q as u64, u_ as u64, sz as u64, opc as u64,
                                  reg[2] as u64, reg[1] as u64, reg[0] as u64]));
        }
        if mn != "fadd" && mn != "fsub" {
            return bad(format!("{}: 不支持的向量 FP 排列 '{}'", mn, arr[0]));
        }
        return hit(encw(32, &[q as u64, (mn == "fsub") as u64, sz as u64,
                              reg[2] as u64, reg[1] as u64, reg[0] as u64]));
    }

    /* --- Advanced SIMD copy: INS / SMOV / UMOV --- */
    if cls == 3 {
        if n != 2 { return bad(format!("{}: 需要 2 个操作数", mn)); }
        if imm4 == 17 {
            let el = a0(0);
            if !matches!(el, b'b'|b'h'|b's'|b'd') || idx[0] >= 0 ||
               !tok[1].starts_with('v') || idx[1] < 0 ||
               a0(1) != el || arr[1].len() != 1 {
                return bad("mov: 标量目标应为 b/h/s/dD, vN.E[idx] 且宽度一致".to_string());
            }
            let esz = if el == b'b' { 8u32 } else if el == b'h' { 16 } else if el == b's' { 32 } else { 64 };
            if idx[1] as u32 > 128/esz - 1 { return bad("mov: lane 索引越界".to_string()); }
            let sh = if esz == 8 { 1u32 } else if esz == 16 { 2 } else if esz == 32 { 3 } else { 4 };
            let imm5 = ((idx[1] as u32) << sh) | (1u32 << (sh - 1));
            return hit(Ok(vec![0x5E000400u32 | (imm5 << 16) | (reg[1] << 5) | reg[0]]));
        }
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
            if if imm4 == 5 { if q == 1 { esz > 32 } else { esz > 16 } }
               else if q == 1 { esz != 64 } else { esz > 32 } {
                return bad(format!("{}: Q 与元素宽度组合官方 UNDEFINED", mn));
            }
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

    /* --- 标量 frecpe/frsqrte 估计 --- */
    if cls == 15 {
        if n != 2 || a0(0) != a0(1) || !matches!(a0(0), b's'|b'd') ||
           arr[0].len() > 1 || arr[1].len() > 1 {
            return bad(format!("{}: 语法应为 {} sN, sN 或 {} dN, dN", mn, mn, mn));
        }
        let w = 0x5E200800u32 | ((mn == "frsqrte") as u32) << 29 |
                ((if a0(0) == b'd' { 3u32 } else { 2 }) << 22) | (1 << 16) |
                (27 << 11) | (reg[1] << 5) | reg[0];
        return hit(Ok(vec![w]));
    }

    /* --- 标量 FCVT 精度转换 / FCVTXN --- */
    if cls == 13 || cls == 14 {
        if n != 2 || vec {
            return bad(format!("{}: 需要 2 个标量 FP 操作数", mn));
        }
        if cls == 14 {
            if a0(0) != b's' || a0(1) != b'd' || arr[0].len() > 1 || arr[1].len() > 1 {
                return bad("fcvtxn: 语法应为 fcvtxn sN, dN".to_string());
            }
            return hit(Ok(vec![0x7E616800u32 | (reg[1] << 5) | reg[0]]));
        }
        if !matches!(a0(0), b's'|b'd'|b'h') || !matches!(a0(1), b's'|b'd'|b'h') ||
           arr[0].len() > 1 || arr[1].len() > 1 {
            return bad("fcvt: 操作数应为 sN/dN/hN".to_string());
        }
        if a0(0) == a0(1) {
            return bad("fcvt: 同精度转换无此指令".to_string());
        }
        return hit(encw(35, &[sf_ftype(a0(1)) as u64,
                              (4 | sf_ftype(a0(0))) as u64,
                              reg[1] as u64, reg[0] as u64]));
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
        assert_eq!(adv3_ops().len(), 50); assert_eq!(fp2().len(), 9);
        assert_eq!(fp1().len(), 11); assert_eq!(fpvec_ops().len(), 25); assert_eq!(cvt().len(), 12);
        assert_eq!(shimm_ops().len(), 18); assert_eq!(fppair_ops().len(), 5);
        assert_eq!(fp16red_ops().len(), 4); assert_eq!(fp16be_ops().len(), 4);
        assert_eq!(fp16v_ops().len(), 25);
    }
    #[test]
    fn three_same() { assert_eq!(decide10("add","v0.8b, v1.8b, v2.8b", &[], 2).0, 0); }
    #[test]
    fn sqrdmlah_sh_vector() {
        // FIX3 镜像 C FIX2, clang 锚点逐字
        assert_eq!(decide10("sqrdmlah","v0.4s, v1.4s, v2.4s", &[], 2).1, vec![0x6e828420]);
        assert_eq!(decide10("sqrdmlsh","v0.8h, v1.8h, v2.8h", &[], 2).1, vec![0x6e428c20]);
        assert_eq!(decide10("sqrdmlah","v0.2s, v1.2s, v2.2s", &[], 2).1, vec![0x2e828420]);
        assert_eq!(decide10("sqrdmlah","v0.16b, v1.16b, v2.16b", &[], 2).0, -1);
        assert_eq!(decide10("sqrdmlsh","v0.2d, v1.2d, v2.2d", &[], 2).0, -1);
    }
    #[test]
    fn famax_famin_vector() {
        // FIX4 mirror C phase50 FEAT_FAMINMAX, clang armv9.6-a+faminmax anchors
        assert_eq!(decide10("famax","v0.4h, v1.4h, v2.4h", &[], 2).1, vec![0x0ec21c20]);
        assert_eq!(decide10("famin","v0.8h, v1.8h, v2.8h", &[], 2).1, vec![0x6ec21c20]);
        assert_eq!(decide10("famax","v0.2s, v1.2s, v2.2s", &[], 2).1, vec![0x0ea2dc20]);
        assert_eq!(decide10("famin","v0.4s, v1.4s, v2.4s", &[], 2).1, vec![0x6ea2dc20]);
        assert_eq!(decide10("famax","v0.2d, v1.2d, v2.2d", &[], 2).1, vec![0x4ee2dc20]);
        assert_eq!(decide10("famin","v0.2d, v1.2d, v2.2d", &[], 2).1, vec![0x6ee2dc20]);
        assert_ne!(decide10("famax","s0, s1, s2", &[], 2).0, 0);
        assert_ne!(decide10("famax","v0.4s, v1.2s, v2.4s", &[], 2).0, 0);
    }
    #[test]
    fn fp2_ok() { assert_eq!(decide10("fadd","s0, s1, s2", &[], 2).0, 0); }
    #[test]
    fn shift_ok() { assert_eq!(decide10("sshr","v0.8b, v1.8b, #1", &[], 2).0, 0); }
    #[test]
    fn miss() { assert_eq!(decide10("zzz","s0, s1", &[], 2).0, 1); }
    #[test]
    fn phase3_forms() {
        assert_eq!(decide10("frintn","s0, s1", &[], 2).0, 0);
        assert_eq!(decide10("fmul","v0.4s, v1.4s, v2.4s", &[], 2).0, 0);
        assert_eq!(decide10("fmla","v0.2d, v1.2d, v2.d[1]", &[], 2).0, 0);
        assert_eq!(decide10("frecpe","s0, s1", &[], 2).0, 0);
        assert_eq!(decide10("fcvt","s0, d1", &[], 2).0, 0);
        assert_eq!(decide10("fcvtxn","s0, d1", &[], 2).0, 0);
        assert_eq!(decide10("mov","v0.s[1], w1", &[], 2).0, 0);
        assert_eq!(decide10("mov","w0, v1.b[1]", &[], 2).0, -1);
        assert_eq!(decide10("fnmul","v0.4s, v1.4s, v2.4s", &[], 2).0, -1);
    }
}
