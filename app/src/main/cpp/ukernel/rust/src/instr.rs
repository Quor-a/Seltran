//! 阶段 2 第八步: AArch64 汇编器「指令分派决策层」第一片搬进 Rust。
//!
//! `src/uk_arm64_asm.c` 的 `asm_instruction` 尾部分派共 324 行; 本片覆盖
//! 伪指令/系统、分支、ADR/ADRP、MOV 家族、ADD/SUB 家族五组, 直接复用
//! crate 内的 `prep` / `parse` / `enc` 模块输出**最终指令字序列**,
//! C 侧包装只剩 `emit32` 应用。其余助记符返回 rc=1 让 C 回退原分派。
//!
//! 三份无共享实现:
//!   - C:      `asm_instruction_c` 真实发射 (作诊断裁判)
//!   - Rust:   `uk_rs_asm_instr` 决策 + enc 编码
//!   - Python: `tools/rust_instr_diff.py` 独立决策/编码模型

use std::ffi::{c_char, c_int, CStr};
use std::panic::catch_unwind;

use crate::prep::prep;
use crate::parse::{parse_reg, parse_shift, parse_extend, cond_code, parse_expr, parse_expr_mod, rel_off, Sym};
use crate::enc::{encode, encode_bitmask};

#[repr(C)]
#[derive(Clone, Copy)]
pub struct UkRsInstrOut {
    pub rc: c_int,          // 0=命中成功 1=未命中(回退 C) -1=命中但错误
    pub nwords: u32,
    pub words: [u32; 16],
    pub err: [c_char; 256],
}
impl Default for UkRsInstrOut {
    fn default() -> Self { unsafe { std::mem::zeroed() } }
}

enum Dec { Miss, Hit(Result<Vec<u32>, String>) }

#[allow(dead_code)]
struct Ctx<'a> {
    mn: &'a str,
    rest: &'a str,
    pass: i32,
    pos: u64,
    syms: Vec<Sym<'a>>,
    tok: Vec<String>,
    pre: i32,
    post: i32,
}

fn cstr_tok(o: &crate::prep::UkRsPrepOut, k: usize) -> String {
    let b: Vec<u8> = o.tok[k].iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
    String::from_utf8_lossy(&b).into_owned()
}

fn enc_word(kind: u32, a: &[u64]) -> Result<u32, String> {
    if kind < 23 { encode(kind, a) } else { crate::enc2::encode2(kind, a) }
}

impl<'a> Ctx<'a> {
    fn n(&self) -> i32 { self.tok.len() as i32 }
    fn t(&self, i: usize) -> &str {
        if i < self.tok.len() { &self.tok[i] } else { "" }
    }
    fn reg(&self, i: usize) -> Result<(u32, i32, i32), String> {
        parse_reg(self.t(i).as_bytes()).ok_or_else(||
            format!("bad register '{}'", self.t(i)))
    }
    fn imm(&self, i: usize) -> Result<u64, String> {
        parse_expr(self.t(i), &self.syms, self.pass).ok_or_else(||
            format!("{}: bad immediate '{}'", self.mn, self.t(i)))
    }
    fn rel(&self, i: usize) -> Result<i64, String> {
        rel_off(self.t(i), &self.syms, self.pass, self.pos)
    }
    fn need(&self, k: i32) -> Result<(), String> {
        if self.n() >= k { Ok(()) } else { Err(format!("{}: too few operands", self.mn)) }
    }
}

/// 复用 mnem.rs 的 Rust 查表 (与 C 包装的 mnem_lookup 同一实现)。
fn mnem_lookup(kind: u32, mn: &str) -> [u64; 9] {
    let mut c = mn.as_bytes().to_vec(); c.push(0);
    let mut o = crate::mnem::UkRsMnemOut::default();
    unsafe { crate::mnem::uk_rs_mnem_table(kind, c.as_ptr() as *const c_char, &mut o); }
    [o.rc as u64, o.idx as u64, o.a0 as u64, o.a1 as u64, o.plen as u64,
     o.acq as u64, o.rel as u64, o.sz as u64, o.fixed as u64]
}
fn suffix_ok(s: &str, sz_in: u32) -> (bool, u32, u32, u32, i32) {
    let mut c = s.as_bytes().to_vec(); c.push(0);
    let mut o = crate::mnem::UkRsSuffixOut { ok:0, acq:0, rel:0, sz:sz_in, fixed:0 };
    unsafe { crate::mnem::uk_rs_mnem_suffix(c.as_ptr() as *const c_char, sz_in, &mut o); }
    (o.ok != 0, o.acq, o.rel, o.sz, o.fixed)
}

/// decode phase53: 寄存器偏移后缀 (与 C parse_ldst_regoff 同口径)。
fn ldst_regoff(c: &Ctx, scale: u64, rm_is64: i32) -> Result<(u64, u64), String> {
    if c.n() < 4 {
        if rm_is64 == 0 {
            return Err(format!("{}: w register offset needs uxtw/sxtw", c.mn));
        }
        return Ok((3, 0));
    }
    let (opt, amt) = if let Some((o, a)) = parse_extend(c.t(3).as_bytes()) {
        (o as u64, a as u64)
    } else if let Some((t, a)) = parse_shift(c.t(3).as_bytes()) {
        if t != 0 { return Err(format!("{}: bad register-offset suffix", c.mn)); }
        (3, a as u64)
    } else {
        return Err(format!("{}: bad register-offset suffix", c.mn));
    };
    if opt != 2 && opt != 3 && opt != 6 && opt != 7 {
        return Err(format!("{}: extend not valid for load/store register offset", c.mn));
    }
    if ((opt == 2 || opt == 6) == (rm_is64 != 0)) {
        return Err(format!("{}: register width mismatch with extend", c.mn));
    }
    if amt != 0 && amt != scale {
        return Err(format!("{}: register-offset shift must be 0 or {}", c.mn, scale));
    }
    Ok((opt, if amt != 0 { 1 } else { 0 }))
}

/// 第一片决策: 返回 Miss 表示交给 C 尾部分派。
fn decide(c: &Ctx) -> Dec {
    let mn = c.mn;
    let hit = |r: Result<Vec<u32>, String>| Dec::Hit(r);
    let one = |k: u32, a: &[u64]| -> Result<Vec<u32>, String> { enc_word(k, a).map(|w| vec![w]) };

    /* --- 伪指令与系统指令 --- */
    /* decode phase58: 系统面与 C 同步 (phase38/41/42/47/48/74/75
     * 此前只落 C, Rust/Python 漏同步): ssbb/pssbb 旧编码实为
     * sb/保留、裸 clrex CRm=0 错位、hint 表缺大半、barrier
     * nXS/#imm 与 dfb/clrex #imm 缺、msr PSTATE 立即数缺、
     * sysreg 表旧 9 项、dc/ic 共享表误放行 dc ivau/ic zva。
     * 无操作数形精确个数, 多余操作数不再静默吞。 */
    if let Some(w) = match mn {
        "nop" => Some(0xD503201Fu32), "yield" => Some(0xD503203F),
        "wfe" => Some(0xD503205F), "wfi" => Some(0xD503207F),
        "sev" => Some(0xD503209F), "sevl" => Some(0xD50320BF),
        "esb" => Some(0xD503221F), "csdb" => Some(0xD503229F),
        "cfinv" => Some(0xD500401F), "xaflag" => Some(0xD500403F),
        "axflag" => Some(0xD500405F),
        "ssbb" => Some(0xD503309F), "pssbb" => Some(0xD503349F),
        "sb" => Some(0xD50330FF), "dgh" => Some(0xD50320DF),
        "xpaclri" => Some(0xD50320FF), "clrbhb" => Some(0xD50322DF),
        "pacia1716" => Some(0xD503211F), "autia1716" => Some(0xD503219F),
        "pacib1716" => Some(0xD503215F), "autib1716" => Some(0xD50321DF),
        "paciasp" => Some(0xD503233F), "pacibsp" => Some(0xD503237F),
        "autiasp" => Some(0xD50323BF), "autibsp" => Some(0xD50323FF),
        "paciaz" => Some(0xD503231F), "pacibz" => Some(0xD503235F),
        "autiaz" => Some(0xD503239F), "autibz" => Some(0xD50323DF),
        "stcph" => Some(0xD503269F), "pacm" => Some(0xD50324FF),
        "pacia171615" => Some(0xDAC18BFE), "pacib171615" => Some(0xDAC18FFE),
        "autia171615" => Some(0xDAC1BBFE), "autib171615" => Some(0xDAC1BFFE),
        "paciasppc" => Some(0xDAC1A3FE), "pacibsppc" => Some(0xDAC1A7FE),
        "pacnbiasppc" => Some(0xDAC183FE), "pacnbibsppc" => Some(0xDAC187FE),
        "retaa" => Some(0xD65F0BFF), "retab" => Some(0xD65F0FFF),
        "eret" => Some(0xD69F03E0), "drps" => Some(0xD6BF03E0),
        _ => None,
    } {
        return hit(if c.n() == 0 { Ok(vec![w]) }
                   else { Err(format!("{}: no operands", mn)) });
    }
    if mn == "stshh" {
        return hit(match (c.n(), c.t(0)) {
            (1, "keep") => Ok(vec![0xD503261F]),
            (1, "strm") => Ok(vec![0xD503263F]),
            _ => Err("stshh: bad operand".to_string()),
        });
    }
    if mn == "shuh" {
        return hit(match (c.n(), c.t(0)) {
            (0, _) => Ok(vec![0xD503265F]),
            (1, "ph") => Ok(vec![0xD503267F]),
            _ => Err("shuh: bad operand".to_string()),
        });
    }
    if mn == "hint" {
        return hit((|| {
            if c.n() != 1 { return Err("hint: bad imm".to_string()); }
            let imm = parse_expr(c.t(0), &c.syms, c.pass)
                .filter(|v| *v <= 127)
                .ok_or_else(|| "hint: bad imm".to_string())?;
            Ok(vec![0xD503201Fu32 | ((imm as u32) << 5)])
        })());
    }
    if mn == "bti" {
        return hit(match (c.n(), c.t(0)) {
            (0, _) => Ok(vec![0xD503241F]),
            (1, "c") => Ok(vec![0xD503245F]),
            (1, "j") => Ok(vec![0xD503249F]),
            (1, "jc") => Ok(vec![0xD50324DF]),
            _ => Err(format!("bti: bad operand '{}'", c.t(0))),
        });
    }
    if let Some((op, w)) = match mn {
        "psb" => Some(("csync", 0xD503223Fu32)),
        "tsb" => Some(("csync", 0xD503225F)),
        "gcsb" => Some(("dsync", 0xD503227F)),
        "chkfeat" => Some(("x16", 0xD503251F)),
        _ => None,
    } {
        return hit(if c.n() == 1 && c.t(0) == op { Ok(vec![w]) }
                   else { Err(format!("{}: want {}", mn, op)) });
    }
    if let Some((w, rctx)) = match mn {
        "wfet" => Some((0xD5031000u32, false)),
        "wfit" => Some((0xD5031020, false)),
        "cfp" => Some((0xD50B7380, true)), "dvp" => Some((0xD50B73A0, true)),
        "cosp" => Some((0xD50B73C0, true)), "cpp" => Some((0xD50B73E0, true)),
        _ => None,
    } {
        return hit((|| {
            let ri = if rctx {
                if c.n() != 2 || c.t(0) != "rctx" {
                    return Err(format!("{}: want rctx, xN", mn));
                }
                1
            } else {
                if c.n() != 1 { return Err(format!("{}: want xN", mn)); }
                0
            };
            let (r1, sp1, i64_1) = c.reg(ri)?;
            if sp1 != 0 || i64_1 == 0 {
                return Err(format!("{}: want x register", mn));
            }
            Ok(vec![w | r1])
        })());
    }
    /* decode phase60: PAC/AUT/XPAC 寄存器形 + PACGA +
     * AUTIA/BSPPCR + AUTIA/BSPPC/RETAA/BSPPC label 形 +
     * 认证分支 BRAA 家族同步 C (此前 Rust/Python 整面
     * Miss, 业务链误拒; C NEED 下限静默吞多余操作数、
     * sp/w Rd 与 xzr modifier 误放行, 同轮精确化)。
     * Rd/Xn x/xzr, modifier x/sp, clang 锚点。 */
    if let Some((w, nops)) = match mn {
        "pacia" => Some((0xDAC10000u32, 2)), "pacib" => Some((0xDAC10400, 2)),
        "autia" => Some((0xDAC11000, 2)), "autib" => Some((0xDAC11400, 2)),
        "pacda" => Some((0xDAC10800, 2)), "pacdb" => Some((0xDAC10C00, 2)),
        "autda" => Some((0xDAC11800, 2)), "autdb" => Some((0xDAC11C00, 2)),
        "paciza" => Some((0xDAC123E0, 1)), "pacizb" => Some((0xDAC127E0, 1)),
        "autiza" => Some((0xDAC133E0, 1)), "autizb" => Some((0xDAC137E0, 1)),
        "pacdza" => Some((0xDAC12BE0, 1)), "pacdzb" => Some((0xDAC12FE0, 1)),
        "autdza" => Some((0xDAC13BE0, 1)), "autdzb" => Some((0xDAC13FE0, 1)),
        "xpaci" => Some((0xDAC143E0, 1)), "xpacd" => Some((0xDAC147E0, 1)),
        _ => None,
    } {
        return hit((|| {
            if c.n() != nops { return Err(format!("{}: bad operand count", mn)); }
            let (r1, sp1, i64_1) = c.reg(0)?;
            if sp1 != 0 || i64_1 == 0 {
                return Err(format!("{}: want x register", mn)); }
            if nops == 2 {
                let (r2, sp2, i64_2) = c.reg(1)?;
                if i64_2 == 0 || (r2 == 31 && sp2 == 0) {
                    return Err(format!("{}: modifier want xN|sp", mn)); }
                return Ok(vec![w | (r2 << 5) | r1]);
            }
            Ok(vec![w | r1])
        })());
    }
    if matches!(mn, "autiasppcr" | "autibsppcr") {
        return hit((|| {
            if c.n() != 1 { return Err(format!("{}: want xN", mn)); }
            let (r1, sp1, i64_1) = c.reg(0)?;
            if sp1 != 0 || i64_1 == 0 {
                return Err(format!("{}: want x register", mn)); }
            Ok(vec![(if mn == "autibsppcr" { 0xDAC1941Eu32 }
                     else { 0xDAC1901E }) | (r1 << 5)])
        })());
    }
    if matches!(mn, "autiasppc" | "autibsppc" | "retaasppc" | "retabsppc") {
        return hit((|| {
            if c.n() != 1 { return Err(format!("{}: want label|imm", mn)); }
            let base = match mn {
                "autiasppc" => 0xF380001Fu32, "autibsppc" => 0xF3A0001F,
                "retaasppc" => 0x5500001F, _ => 0x5520001F };
            let t0 = c.t(0);
            let o: i64 = if t0.starts_with('-') || t0.starts_with('#')
                || t0.as_bytes().first().map_or(false, |b| b.is_ascii_digit()) {
                c.imm(0)? as i64
            } else { c.rel(0)? };
            if o > 0 || o < -262140 || o & 3 != 0 {
                return Err(format!("{}: label offset out of range", mn)); }
            Ok(vec![base | (((-o / 4) as u32) << 5)])
        })());
    }
    if mn == "pacga" {
        return hit((|| {
            if c.n() != 3 { return Err("pacga: want xN, xN, xN|sp".to_string()); }
            let (r1, sp1, i64_1) = c.reg(0)?;
            let (r2, sp2, i64_2) = c.reg(1)?;
            let (rm, sp3, i64_3) = c.reg(2)?;
            if sp1 != 0 || i64_1 == 0 || sp2 != 0 || i64_2 == 0
                || i64_3 == 0 || (rm == 31 && sp3 == 0) {
                return Err("pacga: want xN, xN, xN|sp".to_string()); }
            Ok(vec![0x9AC03000u32 | (rm << 16) | (r2 << 5) | r1])
        })());
    }
    if let Some((w, nops)) = match mn {
        "braa" => Some((0xD71F0800u32, 2)), "blraa" => Some((0xD73F0800, 2)),
        "brab" => Some((0xD71F0C00, 2)), "blrab" => Some((0xD73F0C00, 2)),
        "braaz" => Some((0xD61F081F, 1)), "blraaz" => Some((0xD63F081F, 1)),
        "brabz" => Some((0xD61F0C1F, 1)), "blrabz" => Some((0xD63F0C1F, 1)),
        _ => None,
    } {
        return hit((|| {
            if c.n() != nops { return Err(format!("{}: bad operand count", mn)); }
            let (r1, sp1, i64_1) = c.reg(0)?;
            if sp1 != 0 || i64_1 == 0 {
                return Err(format!("{}: want x register", mn)); }
            if nops == 2 {
                let (r2, sp2, i64_2) = c.reg(1)?;
                if i64_2 == 0 || (r2 == 31 && sp2 == 0) {
                    return Err(format!("{}: modifier want xN|sp", mn)); }
                return Ok(vec![w | (r1 << 5) | r2]);
            }
            Ok(vec![w | (r1 << 5)])
        })());
    }
    if mn == "dfb" {
        return hit(if c.n() == 0 { Ok(vec![0xD5033C9F]) }
                   else { Err("dfb: no operands".to_string()) });
    }
    if mn == "clrex" {
        return hit((|| {
            let crm = if c.n() == 0 { 15 } else if c.n() == 1 {
                match parse_expr(c.t(0), &c.syms, c.pass) {
                    Some(v) if v <= 15 => v as u32,
                    _ => return Err("clrex: bad imm".to_string()),
                }
            } else { return Err("clrex: bad operand".to_string()); };
            Ok(vec![0xD503305Fu32 | (crm << 8)])
        })());
    }
    if matches!(mn, "dmb" | "dsb" | "isb") {
        return hit((|| {
            let opts: [(&str, u32); 12] = [("sy",15),("st",14),("ld",13),("ish",11),
                ("ishst",10),("ishld",9),("nsh",7),("nshst",6),("nshld",5),
                ("osh",3),("oshst",2),("oshld",1)];
            if c.n() > 1 { return Err(format!("{}: bad barrier option", mn)); }
            if mn == "dsb" && c.n() == 1 {
                for (nm, crm) in [("synxs",14u32),("ishnxs",10),
                                  ("nshnxs",6),("oshnxs",2)] {
                    if c.t(0) == nm { return Ok(vec![0xD503303F | (crm << 8)]); }
                }
            }
            let mut crm = 15u32; let mut found = c.n() == 0;
            if c.n() == 1 && c.t(0).starts_with('#') {
                let imm = parse_expr(c.t(0), &c.syms, c.pass)
                    .ok_or_else(|| format!("{}: bad barrier imm", mn))?;
                if mn == "dsb" && (16..=28).contains(&imm) && imm & 3 == 0 {
                    return Ok(vec![0xD503303F | (((imm - 14) as u32) << 8)]);
                }
                if imm > 15 { return Err(format!("{}: bad barrier imm", mn)); }
                crm = imm as u32; found = true;
            }
            if c.n() == 1 && !found {
                for (nm, v) in opts { if c.t(0) == nm { crm = v; found = true; } }
            }
            if !found { return Err(format!("{}: bad barrier option", mn)); }
            if mn == "isb" { return Ok(vec![0xD50330DF | (crm << 8)]); }
            Ok(vec![(if mn == "dsb" { 0xD503309Fu32 } else { 0xD50330BF }) | (crm << 8)])
        })());
    }
    if mn == "msr" && c.n() >= 2 && c.t(1).starts_with('#') {
        return hit((|| {
            if c.n() != 2 { return Err("msr: bad operand count".to_string()); }
            let pf: [(&str, u32); 8] = [
                ("ssbs",0xD503403F),("dit",0xD503405F),("tco",0xD503409F),
                ("daifset",0xD50340DF),("daifclr",0xD50340FF),
                ("uao",0xD500407F),("pan",0xD500409F),("spsel",0xD50040BF)];
            for (nm, base) in pf {
                if c.t(0) != nm { continue; }
                let imm = parse_expr(c.t(1), &c.syms, c.pass)
                    .filter(|v| *v <= 15)
                    .ok_or_else(|| format!("msr {}: bad imm", nm))?;
                return Ok(vec![base | ((imm as u32) << 8)]);
            }
            Err(format!("msr: unsupported PSTATE field '{}'", c.t(0)))
        })());
    }
    if mn == "mrs" || mn == "msr" {
        return hit((|| {
            let sr: [(&str, u32, u32); 34] = [
                ("nzcv",0xD53B4200,0xD51B4200),("daif",0xD53B4220,0xD51B4220),
                ("fpcr",0xD53B4400,0xD51B4400),("fpsr",0xD53B4420,0xD51B4420),
                ("fpmr",0xD53B4440,0xD51B4440),
                ("currentel",0xD5384240,0),("ctr_el0",0xD53B0020,0),
                ("dczid_el0",0xD53B00E0,0),("cntfrq_el0",0xD53BE000,0),
                ("cntvct_el0",0xD53BE040,0),
                ("id_aa64pfr0_el1",0xD5380400,0),("id_aa64zfr0_el1",0xD5380480,0),
                ("id_aa64pfr1_el1",0xD5380420,0),("id_aa64smfr0_el1",0xD53804A0,0),
                ("zcr_el1",0xD5381200,0xD5181200),
                ("smcr_el1",0xD53812C0,0xD51812C0),
                ("svcr",0xD53B4240,0xD51B4240),
                ("tpidr_el0",0xD53BD040,0xD51BD040),
                ("tpidrro_el0",0xD53BD060,0),
                ("midr_el1",0xD5380000,0),("mpidr_el1",0xD53800A0,0),
                ("clidr_el1",0xD5390020,0),("ccsidr_el1",0xD5390000,0),
                ("ccsidr2_el1",0xD5390040,0),
                ("csselr_el1",0xD53A0000,0xD51A0000),
                ("revidr_el1",0xD53800C0,0),
                ("id_aa64dfr0_el1",0xD5380500,0),
                ("id_aa64afr0_el1",0xD5380580,0),
                ("id_aa64isar0_el1",0xD5380600,0),
                ("id_aa64isar1_el1",0xD5380620,0),
                ("id_aa64isar2_el1",0xD5380640,0),
                ("id_aa64mmfr0_el1",0xD5380700,0),
                ("id_aa64mmfr1_el1",0xD5380720,0),
                ("id_aa64mmfr2_el1",0xD5380740,0)];
            let is_mrs = mn == "mrs";
            if c.n() != 2 {
                return Err(format!("{}: bad operand count", mn));
            }
            let nm = if is_mrs { c.t(1) } else { c.t(0) };
            for (n2, rd, wr) in sr {
                if nm != n2 { continue; }
                if !is_mrs && wr == 0 {
                    return Err(format!("msr: {} read-only here", nm));
                }
                let (r1, sp1, i64_1) = c.reg(if is_mrs { 0 } else { 1 })?;
                if sp1 != 0 || i64_1 == 0 {
                    return Err(format!("{}: want x register", mn));
                }
                return Ok(vec![(if is_mrs { rd } else { wr }) | r1]);
            }
            Err(format!("{}: unsupported sysreg '{}'", mn, nm))
        })());
    }
    if mn == "dc" || mn == "ic" {
        return hit((|| {
            /* phase41/42 分表: is_ic 标记, dc ivau/ic zva 拒绝 */
            let ops: [(&str, u32, bool); 43] = [
                ("zva",0xD50B7420,false),("gva",0xD50B7460,false),
                ("gzva",0xD50B7480,false),("cvau",0xD50B7B20,false),
                ("cvac",0xD50B7A20,false),("civac",0xD50B7E20,false),
                ("cvap",0xD50B7C20,false),("cvadp",0xD50B7D20,false),
                ("ivac",0xD5087620,false),("isw",0xD5087640,false),
                ("csw",0xD5087A40,false),("cisw",0xD5087E40,false),
                ("ivau",0xD50B7520,true),("iallu",0xD508751F,true),
                ("ialluis",0xD508711F,true),
                ("igvac",0xD5087660,false),("igsw",0xD5087680,false),
                ("igdvac",0xD50876A0,false),("igdsw",0xD50876C0,false),
                ("cgsw",0xD5087A80,false),("cgdsw",0xD5087AC0,false),
                ("cigsw",0xD5087E80,false),("cigdsw",0xD5087EC0,false),
                ("civaps",0xD5087F20,false),("cigdvaps",0xD5087FA0,false),
                ("zgbva",0xD50B74A0,false),("gbva",0xD50B74E0,false),
                ("cgvac",0xD50B7A60,false),("cgdvac",0xD50B7AA0,false),
                ("cvaoc",0xD50B7B00,false),("cgdvaoc",0xD50B7BE0,false),
                ("cgvap",0xD50B7C60,false),("cgdvap",0xD50B7CA0,false),
                ("cgvadp",0xD50B7D60,false),("cgdvadp",0xD50B7DA0,false),
                ("cigvac",0xD50B7E60,false),("cigdvac",0xD50B7EA0,false),
                ("civaoc",0xD50B7F00,false),("cigdvaoc",0xD50B7FE0,false),
                ("cipae",0xD50C7E00,false),("cigdpae",0xD50C7EE0,false),
                ("cipapa",0xD50E7E20,false),("cigdpapa",0xD50E7EA0,false)];
            let is_ic = mn == "ic";
            c.need(1)?;
            for (nm, w, ic) in ops {
                if c.t(0) != nm || ic != is_ic { continue; }
                if w & 31 == 31 {
                    if c.n() != 1 {
                        return Err(format!("{} {}: no register", mn, nm));
                    }
                    return Ok(vec![w]);
                }
                /* sp 形既有 guest 汇编兼容 (Rt=31); w 形拒绝 */
                if c.n() != 2 { return Err(format!("{}: bad operand count", mn)); }
                let (r1, _, i64_1) = c.reg(1)?;
                if i64_1 == 0 { return Err(format!("{}: want x register", mn)); }
                return Ok(vec![w | r1]);
            }
            Err(format!("{}: unsupported op '{}'", mn, c.t(0)))
        })());
    }
    /* decode phase59: SYS/SYSL 通用形与 AT/TLBI/PLBI/GIC/GICR/
     * APAS/GCS/TRCIT 命名形同步 C (phase41/42 此前只落 C,
     * Rust/Python 整面 Miss; 业务链 Rust 决策层权威时误拒)。
     * 执行面 EL0 UNDEF, 汇编接受不冒充可执行。at/tlbi 寄存器
     * 形精确 2 操作数 (C 同轮修 NEED 下限静默吞多余操作数)。 */
    if mn == "sys" || mn == "sysl" {
        return hit((|| {
            let is_l = mn == "sysl";
            let base = if is_l { 1usize } else { 0 };
            if c.n() != (base + 4) as i32 && c.n() != (base + 5) as i32 {
                return Err(format!("{}: bad operands", mn));
            }
            let mut rt = 31u32;
            if is_l {
                if c.n() != 5 { return Err("sysl: bad operands".to_string()); }
                let (r, sp, i64_1) = c.reg(0)?;
                if sp != 0 || i64_1 == 0 {
                    return Err("sysl: want x register".to_string());
                }
                rt = r;
            }
            let mut v = [0u64; 4];
            for i in 0..4 {
                let t = c.t(base + i);
                if i == 1 || i == 2 {
                    if !t.starts_with('c') {
                        return Err(format!("{}: bad c register '{}'", mn, t));
                    }
                    v[i] = parse_expr(&t[1..], &c.syms, c.pass)
                        .filter(|x| *x <= 15)
                        .ok_or_else(|| format!("{}: bad c register '{}'", mn, t))?;
                } else {
                    v[i] = parse_expr(t, &c.syms, c.pass)
                        .filter(|x| *x <= 7)
                        .ok_or_else(|| format!("{}: bad imm '{}'", mn, t))?;
                }
            }
            if !is_l && c.n() == 5 {
                let (r, sp, i64_1) = c.reg(4)?;
                if sp != 0 || i64_1 == 0 {
                    return Err("sys: want x register".to_string());
                }
                rt = r;
            }
            Ok(vec![0xD5080000u32 | if is_l { 0x00200000 } else { 0 } |
                    ((v[0] as u32) << 16) | ((v[1] as u32) << 12) |
                    ((v[2] as u32) << 8) | ((v[3] as u32) << 5) | rt])
        })());
    }
    if mn == "at" || mn == "tlbi" {
        return hit((|| {
            let at_ops: [(&str, u32, bool); 17] = [
                ("s1e1r",0xD5087800,true),("s1e1w",0xD5087820,true),("s1e0r",0xD5087840,true),
                ("s1e0w",0xD5087860,true),("s1e1rp",0xD5087900,true),("s1e1wp",0xD5087920,true),
                ("s12e1r",0xD50C7880,true),("s12e1w",0xD50C78A0,true),("s12e0r",0xD50C78C0,true),
                ("s12e0w",0xD50C78E0,true),("s1e2r",0xD50C7800,true),("s1e2w",0xD50C7820,true),
                ("s1e3r",0xD50E7800,true),("s1e3w",0xD50E7820,true),("s1e1a",0xD5087940,true),
                ("s1e2a",0xD50C7940,true),("s1e3a",0xD50E7940,true),
            ];
            let tlbi_ops: [(&str, u32, bool); 157] = [
                ("vmalle1is",0xD508831F,false),("vmalle1",0xD508871F,false),("alle2is",0xD50C831F,false),
                ("alle2",0xD50C871F,false),("alle3is",0xD50E831F,false),("alle3",0xD50E871F,false),
                ("alle1is",0xD50C839F,false),("alle1",0xD50C879F,false),("vmalls12e1is",0xD50C83DF,false),
                ("vmalls12e1",0xD50C87DF,false),("vae1is",0xD5088320,true),("vae1",0xD5088720,true),
                ("vae2is",0xD50C8320,true),("vae2",0xD50C8720,true),("vae3is",0xD50E8320,true),
                ("vae3",0xD50E8720,true),("rvae1is",0xD5088220,true),("rvae1",0xD5088620,true),
                ("rvale1is",0xD50882A0,true),("rvale1",0xD50886A0,true),("aside1is",0xD5088340,true),
                ("aside1",0xD5088740,true),("vaae1is",0xD5088360,true),("vaae1",0xD5088760,true),
                ("ipas2e1is",0xD50C8020,true),("ipas2e1",0xD50C8420,true),("ipas2le1is",0xD50C80A0,true),
                ("ipas2le1",0xD50C84A0,true),("ripas2e1is",0xD50C8040,true),("ripas2e1",0xD50C8440,true),
                ("vale1is",0xD50883A0,true),("vale1",0xD50887A0,true),("vale2is",0xD50C83A0,true),
                ("vale2",0xD50C87A0,true),("vale3is",0xD50E83A0,true),("vale3",0xD50E87A0,true),
                ("vmalle1os",0xD508811F,false),("vae1os",0xD5088120,true),("aside1os",0xD5088140,true),
                ("vaae1os",0xD5088160,true),("vale1os",0xD50881A0,true),("vaale1os",0xD50881E0,true),
                ("rvaae1is",0xD5088260,true),("rvaale1is",0xD50882E0,true),("vaale1is",0xD50883E0,true),
                ("rvae1os",0xD5088520,true),("rvaae1os",0xD5088560,true),("rvale1os",0xD50885A0,true),
                ("rvaale1os",0xD50885E0,true),("rvaae1",0xD5088660,true),("rvaale1",0xD50886E0,true),
                ("vaale1",0xD50887E0,true),("vmalle1osnxs",0xD508911F,false),("vae1osnxs",0xD5089120,true),
                ("aside1osnxs",0xD5089140,true),("vaae1osnxs",0xD5089160,true),("vale1osnxs",0xD50891A0,true),
                ("vaale1osnxs",0xD50891E0,true),("rvae1isnxs",0xD5089220,true),("rvaae1isnxs",0xD5089260,true),
                ("rvale1isnxs",0xD50892A0,true),("rvaale1isnxs",0xD50892E0,true),("vmalle1isnxs",0xD508931F,false),
                ("vae1isnxs",0xD5089320,true),("aside1isnxs",0xD5089340,true),("vaae1isnxs",0xD5089360,true),
                ("vale1isnxs",0xD50893A0,true),("vaale1isnxs",0xD50893E0,true),("rvae1osnxs",0xD5089520,true),
                ("rvaae1osnxs",0xD5089560,true),("rvale1osnxs",0xD50895A0,true),("rvaale1osnxs",0xD50895E0,true),
                ("rvae1nxs",0xD5089620,true),("rvaae1nxs",0xD5089660,true),("rvale1nxs",0xD50896A0,true),
                ("rvaale1nxs",0xD50896E0,true),("vae1nxs",0xD5089720,true),("aside1nxs",0xD5089740,true),
                ("vaae1nxs",0xD5089760,true),("vale1nxs",0xD50897A0,true),("vaale1nxs",0xD50897E0,true),
                ("ripas2le1is",0xD50C80C0,true),("alle2os",0xD50C811F,false),("vae2os",0xD50C8120,true),
                ("alle1os",0xD50C819F,false),("vale2os",0xD50C81A0,true),("vmalls12e1os",0xD50C81DF,false),
                ("rvae2is",0xD50C8220,true),("vmallws2e1is",0xD50C825F,false),("rvale2is",0xD50C82A0,true),
                ("ipas2e1os",0xD50C8400,true),("ripas2e1os",0xD50C8460,true),("ipas2le1os",0xD50C8480,true),
                ("ripas2le1",0xD50C84C0,true),("ripas2le1os",0xD50C84E0,true),("rvae2os",0xD50C8520,true),
                ("vmallws2e1os",0xD50C855F,false),("rvale2os",0xD50C85A0,true),("rvae2",0xD50C8620,true),
                ("rvale2",0xD50C86A0,true),("ipas2e1isnxs",0xD50C9020,true),("ripas2e1isnxs",0xD50C9040,true),
                ("ipas2le1isnxs",0xD50C90A0,true),("ripas2le1isnxs",0xD50C90C0,true),("alle2osnxs",0xD50C911F,false),
                ("vae2osnxs",0xD50C9120,true),("alle1osnxs",0xD50C919F,false),("vale2osnxs",0xD50C91A0,true),
                ("vmalls12e1osnxs",0xD50C91DF,false),("rvae2isnxs",0xD50C9220,true),("vmallws2e1isnxs",0xD50C925F,false),
                ("rvale2isnxs",0xD50C92A0,true),("alle2isnxs",0xD50C931F,false),("vae2isnxs",0xD50C9320,true),
                ("alle1isnxs",0xD50C939F,false),("vale2isnxs",0xD50C93A0,true),("vmalls12e1isnxs",0xD50C93DF,false),
                ("ipas2e1osnxs",0xD50C9400,true),("ipas2e1nxs",0xD50C9420,true),("ripas2e1nxs",0xD50C9440,true),
                ("ripas2e1osnxs",0xD50C9460,true),("ipas2le1osnxs",0xD50C9480,true),("ipas2le1nxs",0xD50C94A0,true),
                ("ripas2le1nxs",0xD50C94C0,true),("ripas2le1osnxs",0xD50C94E0,true),("rvae2osnxs",0xD50C9520,true),
                ("vmallws2e1osnxs",0xD50C955F,false),("rvale2osnxs",0xD50C95A0,true),("rvae2nxs",0xD50C9620,true),
                ("rvale2nxs",0xD50C96A0,true),("vae2nxs",0xD50C9720,true),("vale2nxs",0xD50C97A0,true),
                ("alle3os",0xD50E811F,false),("vae3os",0xD50E8120,true),("vale3os",0xD50E81A0,true),
                ("rvae3is",0xD50E8220,true),("rvale3is",0xD50E82A0,true),("rpaos",0xD50E8460,true),
                ("rpalos",0xD50E84E0,true),("rvae3os",0xD50E8520,true),("rvale3os",0xD50E85A0,true),
                ("rvae3",0xD50E8620,true),("rvale3",0xD50E86A0,true),("alle3osnxs",0xD50E911F,false),
                ("vae3osnxs",0xD50E9120,true),("vale3osnxs",0xD50E91A0,true),("rvae3isnxs",0xD50E9220,true),
                ("rvale3isnxs",0xD50E92A0,true),("alle3isnxs",0xD50E931F,false),("vae3isnxs",0xD50E9320,true),
                ("vale3isnxs",0xD50E93A0,true),("rvae3osnxs",0xD50E9520,true),("rvale3osnxs",0xD50E95A0,true),
                ("rvae3nxs",0xD50E9620,true),("rvale3nxs",0xD50E96A0,true),("vae3nxs",0xD50E9720,true),
                ("vale3nxs",0xD50E97A0,true),
            ];
            let ops: &[(&str, u32, bool)] =
                if mn == "at" { &at_ops } else { &tlbi_ops };
            c.need(1)?;
            for (nm, w, reg) in ops {
                if c.t(0) != *nm { continue; }
                if !reg {
                    if c.n() != 1 {
                        return Err(format!("{} {}: no register", mn, nm));
                    }
                    return Ok(vec![*w]);
                }
                if c.n() != 2 {
                    return Err(format!("{}: bad operand count", mn));
                }
                let (r1, sp1, i64_1) = c.reg(1)?;
                if sp1 != 0 || i64_1 == 0 {
                    return Err(format!("{}: want x register", mn));
                }
                return Ok(vec![(w & !31u32) | r1]);
            }
            Err(format!("{}: unsupported op '{}'", mn, c.t(0)))
        })());
    }
    if matches!(mn, "plbi" | "gic" | "gicr" | "trcit" | "gcspushm" |
                "gcsss1" | "apas" | "gcspopm" | "gcsss2") {
        return hit((|| {
            /* kind: 0=op,Xt 1=op 无寄存器 2=Xt 单操作数 3=Xt,op */
            let ops: [(&str, &str, u32, u32); 74] = [
                ("plbi","vmalle1os",0xD508A11F,1),("plbi","perme1os",0xD508A120,0),
                ("plbi","aside1os",0xD508A140,0),("plbi","permae1os",0xD508A160,0),
                ("plbi","vmalle1is",0xD508A31F,1),("plbi","perme1is",0xD508A320,0),
                ("plbi","aside1is",0xD508A340,0),("plbi","permae1is",0xD508A360,0),
                ("plbi","perme1",0xD508A720,0),("plbi","aside1",0xD508A740,0),
                ("plbi","permae1",0xD508A760,0),("plbi","vmalle1osnxs",0xD508A91F,1),
                ("plbi","perme1osnxs",0xD508A920,0),("plbi","aside1osnxs",0xD508A940,0),
                ("plbi","permae1osnxs",0xD508A960,0),("plbi","vmalle1isnxs",0xD508AB1F,1),
                ("plbi","perme1isnxs",0xD508AB20,0),("plbi","aside1isnxs",0xD508AB40,0),
                ("plbi","permae1isnxs",0xD508AB60,0),("plbi","perme1nxs",0xD508AF20,0),
                ("plbi","aside1nxs",0xD508AF40,0),("plbi","permae1nxs",0xD508AF60,0),
                ("gic","cddis",0xD508C100,0),("gic","cden",0xD508C120,0),
                ("gic","cdpri",0xD508C140,0),("gic","cdaff",0xD508C160,0),
                ("gic","cdpend",0xD508C180,0),("gic","cdrcfg",0xD508C1A0,0),
                ("gic","cddi",0xD508C200,0),("gic","cdhm",0xD508C220,0),
                ("trcit","",0xD50B72E0,2),("gcspushm","",0xD50B7700,2),
                ("gcsss1","",0xD50B7740,2),("plbi","alle2os",0xD50CA11F,1),
                ("plbi","perme2os",0xD50CA120,0),("plbi","alle1os",0xD50CA19F,1),
                ("plbi","alle2is",0xD50CA31F,1),("plbi","perme2is",0xD50CA320,0),
                ("plbi","alle1is",0xD50CA39F,1),("plbi","perme2",0xD50CA720,0),
                ("plbi","alle2osnxs",0xD50CA91F,1),("plbi","perme2osnxs",0xD50CA920,0),
                ("plbi","alle1osnxs",0xD50CA99F,1),("plbi","alle2isnxs",0xD50CAB1F,1),
                ("plbi","perme2isnxs",0xD50CAB20,0),("plbi","alle1isnxs",0xD50CAB9F,1),
                ("plbi","perme2nxs",0xD50CAF20,0),("gic","vddis",0xD50CC100,0),
                ("gic","vden",0xD50CC120,0),("gic","vdpri",0xD50CC140,0),
                ("gic","vdaff",0xD50CC160,0),("gic","vdpend",0xD50CC180,0),
                ("gic","vdrcfg",0xD50CC1A0,0),("gic","vddi",0xD50CC200,0),
                ("gic","vdhm",0xD50CC220,0),("apas","",0xD50E7000,2),
                ("plbi","perme3os",0xD50EA120,0),("plbi","perme3is",0xD50EA320,0),
                ("plbi","perme3",0xD50EA720,0),("plbi","perme3osnxs",0xD50EA920,0),
                ("plbi","perme3isnxs",0xD50EAB20,0),("plbi","perme3nxs",0xD50EAF20,0),
                ("gic","lddis",0xD50EC100,0),("gic","lden",0xD50EC120,0),
                ("gic","ldpri",0xD50EC140,0),("gic","ldaff",0xD50EC160,0),
                ("gic","ldpend",0xD50EC180,0),("gic","ldrcfg",0xD50EC1A0,0),
                ("gic","lddi",0xD50EC200,0),("gic","ldhm",0xD50EC220,0),
                ("gicr","cdia",0xD528C300,3),("gicr","cdnmia",0xD528C320,3),
                ("gcspopm","",0xD52B7720,2),("gcsss2","",0xD52B7760,2),
            ];
            for (m2, op, w, kind) in ops {
                if mn != m2 { continue; }
                if kind == 2 {
                    if c.n() != 1 {
                        return Err(format!("{}: bad operand count", mn));
                    }
                    let (r1, sp1, i64_1) = c.reg(0)?;
                    if sp1 != 0 || i64_1 == 0 {
                        return Err(format!("{}: want x register", mn));
                    }
                    return Ok(vec![w | r1]);
                }
                if kind == 3 {
                    if c.n() != 2 || c.t(1) != op { continue; }
                    let (r1, sp1, i64_1) = c.reg(0)?;
                    if sp1 != 0 || i64_1 == 0 {
                        return Err(format!("{}: want x register", mn));
                    }
                    return Ok(vec![w | r1]);
                }
                if c.n() < 1 || c.t(0) != op { continue; }
                if kind == 1 {
                    if c.n() != 1 {
                        return Err(format!("{} {}: no register", mn, op));
                    }
                    return Ok(vec![w]);
                }
                if c.n() != 2 {
                    return Err(format!("{}: bad operand count", mn));
                }
                let (r1, sp1, i64_1) = c.reg(1)?;
                if sp1 != 0 || i64_1 == 0 {
                    return Err(format!("{}: want x register", mn));
                }
                return Ok(vec![w | r1]);
            }
            Err(format!("{}: unsupported op", mn))
        })());
    }
    // decode phase52: prfm literal/寄存器偏移/rprfm + slc/ir
    // 命名 + 基址/写回/多余操作数拒绝 (与 C 同口径)
    if mn == "rprfm" {
        return hit((|| {
            let rprf: [(&str, u64); 4] = [("pldkeep",0),("pstkeep",1),
                ("pldstrm",4),("pststrm",5)];
            if c.n() != 3 || c.pre != 0 || c.post != 0 || !c.rest.contains('[') {
                return Err("rprfm: want #imm6, xm, [xn]".to_string());
            }
            let v = if c.t(0).starts_with('#') {
                match parse_expr(c.t(0), &c.syms, c.pass) {
                    Some(v) if v <= 63 => v,
                    _ => return Err("rprfm: bad imm6".to_string()),
                }
            } else {
                match rprf.iter().find(|(nm, _)| *nm == c.t(0)) {
                    Some((_, v)) => *v,
                    None => return Err(format!("rprfm: bad prfop '{}'", c.t(0))),
                }
            };
            let (xm, sp1, i64_1) = c.reg(1)?;
            let (rn, sp2, i64_2) = c.reg(2)?;
            if sp1 != 0 || i64_1 == 0 || i64_2 == 0 || (sp2 == 0 && rn == 31) {
                return Err("rprfm: bad register".to_string());
            }
            let opt = 2u32 | (((v >> 5) as u32) << 2) | (((v >> 4) & 1) as u32);
            let sbit = ((v >> 3) & 1) as u32;
            Ok(vec![0xF8A00000u32 | (xm << 16) | (opt << 13) | (sbit << 12) |
                    (2u32 << 10) | (rn << 5) | (24u32 | ((v as u32) & 7))])
        })());
    }
    if mn == "prfm" || mn == "prfum" {
        return hit((|| {
            let prf: [(&str, u32); 25] = [
                ("pldl1keep",0),("pldl1strm",1),("pldl2keep",2),("pldl2strm",3),
                ("pldl3keep",4),("pldl3strm",5),("pldslckeep",6),("pldslcstrm",7),
                ("plil1keep",8),("plil1strm",9),("plil2keep",10),("plil2strm",11),
                ("plil3keep",12),("plil3strm",13),("plislckeep",14),("plislcstrm",15),
                ("pstl1keep",16),("pstl1strm",17),("pstl2keep",18),("pstl2strm",19),
                ("pstl3keep",20),("pstl3strm",21),("pstslckeep",22),("pstslcstrm",23),
                ("ir",24)];
            c.need(2)?;
            let op = if c.t(0).starts_with('#') {
                match parse_expr(c.t(0), &c.syms, c.pass) {
                    Some(v) if v <= 31 => v as u32,
                    _ => return Err("prfm: bad prfop".to_string()),
                }
            } else {
                match prf.iter().find(|(nm, _)| *nm == c.t(0)) {
                    Some((_, v)) => *v,
                    None => return Err(format!("prfm: bad prfop '{}'", c.t(0))),
                }
            };
            if !c.rest.contains('[') {
                if mn != "prfm" || c.n() != 2 {
                    return Err(format!("{}: no literal form", mn));
                }
                let t = parse_expr(c.t(1), &c.syms, c.pass).ok_or_else(||
                    format!("prfm: unknown literal label '{}'", c.t(1)))?;
                return one(18, &[3, op as u64,
                    (t as i64).wrapping_sub(c.pos as i64) as u64]);
            }
            if c.pre != 0 || c.post != 0 || c.n() > 4 {
                return Err(format!("{}: bad operands", mn));
            }
            let (rn, sp2, i64_2) = c.reg(1)?;
            if i64_2 == 0 || (sp2 == 0 && rn == 31) {
                return Err(format!("{}: base must be x register or sp", mn));
            }
            if c.n() >= 3 && !c.t(2).starts_with('#') &&
               parse_reg(c.t(2).as_bytes()).is_some() {
                if mn != "prfm" {
                    return Err("prfum: no register-offset form".to_string());
                }
                let (rm, sp3, i64_3) = c.reg(2)?;
                if sp3 != 0 { return Err("prfm: bad offset register".to_string()); }
                let (opt, sbit) = if c.n() >= 4 {
                    let (o, amt) = if let Some((o, a)) =
                        parse_extend(c.t(3).as_bytes()) { (o, a) }
                    else if let Some((t, a)) = parse_shift(c.t(3).as_bytes()) {
                        if t != 0 { return Err(
                            "prfm: bad register-offset suffix".to_string()); }
                        (3, a)
                    } else { return Err(
                        "prfm: bad register-offset suffix".to_string()); };
                    if o != 2 && o != 3 && o != 6 && o != 7 {
                        return Err("prfm: extend not valid".to_string());
                    }
                    if ((o == 2 || o == 6) == (i64_3 != 0)) || (amt != 0 && amt != 3) {
                        return Err("prfm: register-offset mismatch".to_string());
                    }
                    (o, if amt != 0 {1u32} else {0})
                } else {
                    if i64_3 == 0 {
                        return Err("prfm: w offset needs uxtw/sxtw".to_string());
                    }
                    (3, 0)
                };
                return Ok(vec![0xF8A00000u32 | (rm << 16) | (opt << 13) |
                    (sbit << 12) | (2u32 << 10) | (rn << 5) | op]);
            }
            let mut o: i64 = 0;
            if c.n() >= 4 { return Err(format!("{}: bad operands", mn)); }
            if c.n() >= 3 {
                // decode phase62: prfm :lo12: (prfum/未对齐拒)
                let (v, mod_kind) = parse_expr_mod(c.t(2), &c.syms,
                    c.pass, mn == "prfm", false)
                    .ok_or_else(|| "prfm: bad offset".to_string())?;
                o = v as i64;
                if mod_kind != 0 && o & 7 != 0 {
                    return Err("prfm: :lo12: unaligned".to_string());
                }
            }
            if mn == "prfum" || o < 0 || o & 7 != 0 {
                if !(-256..=255).contains(&o) {
                    return Err("prfum: offset range".to_string());
                }
                return Ok(vec![0xF8800000u32 | (((o as u32) & 0x1FF) << 12) | (rn << 5) | op]);
            }
            if o > 32760 { return Err("prfm: offset range".to_string()); }
            Ok(vec![0xF9800000u32 | ((o as u32 >> 3) << 10) | (rn << 5) | op])
        })());
    }
    if matches!(mn, "adc"|"adcs"|"sbc"|"sbcs"|"ngc"|"ngcs") {
        return hit((|| {
            let is_ngc = mn.starts_with("ngc");
            let op = if mn.starts_with('s') || is_ngc { 1u32 } else { 0 };
            let sbit = if mn.ends_with('s') { 1u32 } else { 0 };
            let (rd, i64_1, rn, rm): (u32, i32, u32, u32);
            if is_ngc {
                c.need(2)?;
                let a = c.reg(0)?; rd = a.0; i64_1 = a.2; rm = c.reg(1)?.0; rn = 31;
            } else {
                c.need(3)?;
                let a = c.reg(0)?; rd = a.0; i64_1 = a.2;
                rn = c.reg(1)?.0; rm = c.reg(2)?.0;
            }
            Ok(vec![((i64_1 as u32) << 31) | (op << 30) | (sbit << 29) |
                    0x1A000000 | (rm << 16) | (rn << 5) | rd])
        })());
    }
    if matches!(mn, "neg"|"negs"|"mvn") {
        return hit((|| {
            c.need(2)?;
            let (rd, _, i64_1) = c.reg(0)?;
            let (rm, _, _) = c.reg(1)?;
            let (mut shift, mut amt) = (0u32, 0u32);
            if c.n() >= 3 {
                if let Some((t, a)) = parse_shift(c.t(2).as_bytes()) {
                    shift = t; amt = a;
                }
            }
            let sf = (i64_1 as u32) << 31;
            if mn == "mvn" {
                Ok(vec![sf | 0x2A200000 | (shift << 22) | (rm << 16) |
                        (amt << 10) | (31 << 5) | rd])
            } else {
                let sbit = if mn == "negs" { 1u32 << 29 } else { 0 };
                Ok(vec![sf | (1 << 30) | sbit | 0x0B000000 | (shift << 22) |
                        (rm << 16) | (amt << 10) | (31 << 5) | rd])
            }
        })());
    }
    if mn == "ccmp" || mn == "ccmn" {
        return hit((|| {
            c.need(4)?;
            let (rn, _, i64_1) = c.reg(0)?;
            let cc = cond_code(c.t(3).as_bytes());
            if cc < 0 { return Err("ccmp: bad condition".to_string()); }
            let nzcv = match parse_expr(c.t(2), &c.syms, c.pass) {
                Some(v) if v <= 15 => v as u32,
                _ => return Err("ccmp: bad nzcv".to_string()),
            };
            let sf = (i64_1 as u32) << 31;
            if c.t(1).starts_with('#') {
                let imm = match parse_expr(c.t(1), &c.syms, c.pass) {
                    Some(v) if v <= 31 => v as u32,
                    _ => return Err("ccmp: bad imm5".to_string()),
                };
                return Ok(vec![sf | (if mn == "ccmp" { 0x7A400800 } else { 0x3A400800 }) |
                               (imm << 16) | ((cc as u32) << 12) | (rn << 5) | nzcv]);
            }
            let (rm, _, _) = c.reg(1)?;
            Ok(vec![sf | (if mn == "ccmp" { 0x7A400000 } else { 0x3A400000 }) |
                    (rm << 16) | ((cc as u32) << 12) | (rn << 5) | nzcv])
        })());
    }
    if mn == "mov" && c.rest.contains('[') {
        /* MOV lane 别名: mov vN.T[i], wN = INS; mov wN, vN.s[i]/xN, vN.d[i] = UMOV */
        return hit((|| {
            let parts: Vec<&str> = c.rest.split(',').map(|x| x.trim()).collect();
            if parts.len() != 2 { return Err("mov: bad operand".to_string()); }
            let lane = |s: &str| -> Option<(u32, u8, u32)> {
                let b = s.as_bytes();
                if b.first() != Some(&b'v') { return None; }
                let dot = s.find('.')?;
                let reg: u32 = s[1..dot].parse().ok()?;
                if reg > 31 { return None; }
                let el = *b.get(dot + 1)?;
                if !matches!(el, b'b'|b'h'|b's'|b'd') { return None; }
                let lb = s.find('[')?; let rb = s.find(']')?;
                let idx: u32 = s[lb+1..rb].trim().parse().ok()?;
                Some((reg, el, idx))
            };
            let copy = |q: u32, el: u8, idx: u32, imm4: u32, rn: u32, rd: u32|
                -> Result<Vec<u32>, String> {
                let esz = match el { b'b' => 8, b'h' => 16, b's' => 32, _ => 64 };
                if idx > 128 / esz - 1 {
                    return Err("ins: lane 索引越界".to_string());
                }
                let sh = match esz { 8 => 1, 16 => 2, 32 => 3, _ => 4 };
                let imm5 = (idx << sh) | (1u32 << (sh - 1));
                Ok(vec![(q << 30) | 0x0E000000 | (imm5 << 16) | (imm4 << 11) |
                        (1 << 10) | (rn << 5) | rd])
            };
            if let Some((vreg, el, idx)) = lane(parts[0]) {
                let (g, _, _) = parse_reg(parts[1].as_bytes())
                    .ok_or_else(|| format!("bad register '{}'", parts[1]))?;
                if (el == b'd') != parts[1].starts_with('x') {
                    return Err("ins: D 元素用 x 源, B/H/S 元素用 w 源".to_string());
                }
                return copy(1, el, idx, 3, g, vreg);
            }
            if let Some((vreg, el, idx)) = lane(parts[1]) {
                if el != b's' && el != b'd' {
                    return Err("mov: B/H lane 到 GPR 无 MOV 别名, 请用 umov".to_string());
                }
                let (g, _, _) = parse_reg(parts[0].as_bytes())
                    .ok_or_else(|| format!("bad register '{}'", parts[0]))?;
                let q = if parts[0].starts_with('x') { 1 } else { 0 };
                if el == b'd' && q == 0 {
                    return Err("mov: D 元素要求 Xd".to_string());
                }
                return copy(q, el, idx, 7, vreg, g);
            }
            Err("mov: bad operand".to_string())
        })());
    }
    if matches!(mn, "svc" | "hlt" | "brk" | "udf") {   // FIX45: udf 同步
        return hit((|| {
            let base: u32 = if mn == "svc" { 0xD4000001 }
                           else if mn == "brk" { 0xD4200000 }
                           else if mn == "udf" { 0 } else { 0xD4400000 };
            c.need(1)?; let imm = c.imm(0)?;
            if mn == "udf" {
                if imm > 0xFFFF { return Err("udf: bad immediate".to_string()); }
                return Ok(vec![imm as u32]);   // imm16 低位不移位
            }
            Ok(vec![base | (((imm as u32) & 0xFFFF) << 5)])
        })());
    }
    if mn == "ret" {
        let r1 = if c.n() >= 1 { parse_reg(c.t(0).as_bytes()).map(|x| x.0).unwrap_or(30) } else { 30 };
        return hit(one(9, &[2, r1 as u64]));
    }
    if mn == "br" || mn == "blr" {
        return hit((|| { c.need(1)?; let (r1,_,_) = c.reg(0)?;
                         one(9, &[if mn=="blr" {1} else {0}, r1 as u64]) })());
    }
    /* --- 分支 --- */
    if mn == "b" || mn == "bl" {
        return hit((|| {
            c.need(1)?; let off = c.rel(0)?;
            if off & 3 != 0 {
                return Err(format!("branch target not aligned (off={} pos={})", off, c.pos));
            }
            one(5, &[if mn=="bl" {1} else {0}, off as u64])
        })());
    }
    if mn.as_bytes().len() >= 2 && &mn.as_bytes()[..2] == b"b." {
        let cc = cond_code(&mn.as_bytes()[2..]);
        if cc >= 0 {
            return hit((|| { c.need(1)?; let off = c.rel(0)?;
                             one(6, &[cc as u64, off as u64]) })());
        }
    }
    if mn.as_bytes().len() >= 3 && &mn.as_bytes()[..3] == b"bc." {
        /* BC.cond (FEAT_HBC): cond bit4 = hint, kind6 直拼 */
        let cc = cond_code(&mn.as_bytes()[3..]);
        if cc >= 0 {
            return hit((|| { c.need(1)?; let off = c.rel(0)?;
                             one(6, &[(cc | 16) as u64, off as u64]) })());
        }
    }
    if mn == "cbz" || mn == "cbnz" {
        return hit((|| {
            c.need(2)?; let (r1,_,i64_1) = c.reg(0)?; let off = c.rel(1)?;
            one(7, &[if i64_1 != 0 {1} else {0}, if mn=="cbnz" {1} else {0},
                     r1 as u64, off as u64])
        })());
    }
    if mn == "tbz" || mn == "tbnz" {
        return hit((|| {
            c.need(3)?; let (r1,_,_) = c.reg(0)?;
            let imm = parse_expr(c.t(1), &c.syms, c.pass).ok_or("tbz: bad bit")?;
            let bit = imm as u32;
            let o = rel_off(c.t(2), &c.syms, c.pass, c.pos)?;
            if bit > 63 { return Err("tbz bit > 63".into()); }
            one(8, &[if mn=="tbnz" {1} else {0}, bit as u64, r1 as u64, o as u64])
        })());
    }
    /* --- ADR / ADRP --- */
    if mn == "adr" || mn == "adrp" {
        return hit((|| {
            // decode phase62: 精确 2 操作数 + 不许 sp/w (此前
            // need 只查下限且忽略 sp/宽度, adr w0/sp/多余
            // 操作数误编 x 形; C 一直拒绝)
            if c.n() != 2 { return Err(format!("{}: bad operand", mn)); }
            let (rd,sp1,i64_1) = c.reg(0)?;
            if sp1 != 0 || i64_1 == 0 {
                return Err(format!("{}: bad operand", mn));
            }
            let t = parse_expr(c.t(1), &c.syms, c.pass).ok_or("adr: unknown label")?;
            let is_adrp = mn == "adrp";
            let off = if is_adrp {
                ((t & !0xFFFu64) as i64).wrapping_sub((c.pos & !0xFFFu64) as i64)
            } else { (t as i64).wrapping_sub(c.pos as i64) };
            one(4, &[if is_adrp {1} else {0}, rd as u64, off as u64])
        })());
    }
    /* --- MOV 家族 --- */
    if matches!(mn, "movz" | "movk" | "movn") {
        return hit((|| {
            let opc: u64 = if mn=="movz" {2} else if mn=="movk" {3} else {0};
            let mut hw = 0u64;
            // decode phase57: kind1 sf 前置 (phase49 只同步 enc/C,
            // 决策层漏 sf 使参数整体错位); 精确个数/sp/hw 同 C
            if c.n() != 2 && c.n() != 3 { return Err(format!("{}: bad operand count", mn)); }
            let (rd,sp1,i64_1) = c.reg(0)?;
            // decode phase62: :abs_g*_nc:/:abs_g3: 隐含 hw,
            // 显式 lsl 并存/w 形 hw>=2 拒同 C/clang
            let (imm, mod_kind) = parse_expr_mod(c.t(1), &c.syms, c.pass,
                false, true)
                .ok_or_else(|| format!("{}: bad immediate '{}'", mn, c.t(1)))?;
            if sp1 != 0 { return Err(format!("{}: bad operand", mn)); }
            if mod_kind != 0 {
                if c.n() == 3 {
                    return Err(format!("{}: modifier with explicit shift", mn));
                }
                hw = (mod_kind - 2) as u64;
                if hw >= if i64_1 != 0 {4} else {2} {
                    return Err(format!("{}: modifier hw out of range", mn));
                }
                return one(1, &[i64_1 as u64, opc, rd as u64, imm, hw]);
            }
            if c.n() == 3 {
                match parse_shift(c.t(2).as_bytes()) {
                    Some((0,a)) if a % 16 == 0 && a < if i64_1 != 0 {64} else {32} => hw = (a/16) as u64,
                    _ => return Err(format!("{}: bad shift", mn)),
                }
            }
            one(1, &[i64_1 as u64, opc, rd as u64, imm, hw])
        })());
    }
    if mn == "mov" {
        return hit((|| {
            // decode phase61: 优选形同 C phase49 (单块 MOVZ 含
            // hw>0/取反单块 MOVN/位掩码 ORR nz>=2), sp 立即数
            // 与 w 超宽拒绝, 精确 2 操作数
            if c.n() != 2 { return Err("mov: bad operand count".into()); }
            let (rd,sp1,i64_1) = c.reg(0)?;
            if c.t(1).as_bytes().first() == Some(&b'#') {
                if sp1 != 0 { return Err("mov: sp must not take immediate".into()); }
                let raw = c.imm(1)?;
                if i64_1 == 0 && raw > 0xFFFF_FFFF && raw >> 32 != 0xFFFF_FFFF {
                    return Err("mov: immediate out of range".into());
                }
                let mask: u64 = if i64_1 != 0 { u64::MAX } else { 0xFFFF_FFFF };
                let imm = raw & mask; let inv = !imm & mask;
                let halves = if i64_1 != 0 { 4 } else { 2 };
                let part = |v: u64, h: usize| (v >> (16*h)) & 0xFFFF;
                let nz: Vec<usize> = (0..halves).filter(|&h| part(imm, h) != 0).collect();
                if nz.len() <= 1 {
                    let fh = nz.first().copied().unwrap_or(0);
                    return one(1, &[i64_1 as u64, 2, rd as u64, part(imm, fh), fh as u64]);
                }
                let inz: Vec<usize> = (0..halves).filter(|&h| part(inv, h) != 0).collect();
                if inz.len() <= 1 {
                    let fh = inz.first().copied().unwrap_or(0);
                    return one(1, &[i64_1 as u64, 0, rd as u64, part(inv, fh), fh as u64]);
                }
                if encode_bitmask(imm, i64_1 != 0).is_some() {
                    return one(2, &[i64_1 as u64, 1, rd as u64, 31, imm]);
                }
                let mut ws = Vec::new();
                for (i, &h) in nz.iter().enumerate() {
                    ws.push(enc_word(1, &[i64_1 as u64, if i == 0 {2} else {3},
                                          rd as u64, part(imm, h), h as u64])?);
                }
                return Ok(ws);
            }
            let (r2,sp2,i64_2) = parse_reg(c.t(1).as_bytes()).ok_or("mov: bad operand")?;
            if i64_2 != i64_1 { return Err("mov: register width mismatch".into()); }
            if sp1 != 0 || sp2 != 0 {
                return one(0, &[i64_1 as u64, 0, 0, rd as u64, r2 as u64, 0, 0]);
            }
            one(10, &[i64_1 as u64, 1, 0, 0, 0, r2 as u64, 31, rd as u64])
        })());
    }
    /* --- ADD/SUB 立即数 / 寄存器 --- */
    if mn.starts_with("add") || mn.starts_with("sub") || mn == "cmp" || mn == "cmn" {
        return hit((|| {
            let is_cmp = mn == "cmp" || mn == "cmn";
            let mut is_sub = mn.starts_with('s') || is_cmp;
            let mut s_ = 0u64;
            if mn == "adds" || mn == "subs" || is_cmp { s_ = 1; }
            if mn == "cmn" { is_sub = false; }
            c.need(2)?;
            // decode phase57: kind0/11/12 sf 前置同上; sf 取 Rd
            // (cmp/cmn 取 Rn) 宽度, sp 参与寄存器形走扩展形同 C
            let (rd, i_rn, i64_1, sp_any) = if is_cmp {
                let (rn,sp1,i64_1) = c.reg(0)?;
                (31u32, rn, i64_1, sp1 != 0)
            } else {
                c.need(3)?; let (rd,sp1,i64_1) = c.reg(0)?;
                let (rn,sp2,i64_2) = c.reg(1)?;
                if i64_2 != i64_1 { return Err(format!("{}: register width mismatch", mn)); }
                if s_ != 0 && sp1 != 0 { return Err(format!("{}: Rd must not be sp", mn)); }
                (rd, rn, i64_1, sp1 != 0 || sp2 != 0)
            };
            if !(if is_cmp { c.n() == 2 || c.n() == 3 } else { c.n() == 3 || c.n() == 4 }) {
                return Err(format!("{}: bad operand count", mn));
            }
            let oi = if is_cmp { 1 } else { 2 };
            if matches!(c.t(oi).as_bytes().first(), Some(&b'#') | Some(&b':')) {
                // decode phase61: 负立即数翻转/lsl #12 校验同 C
                // phase49; 此前负数误拒、#1,lsl#12 编 imm0、
                // lsl#24/asr/多余操作数静默吞
                // decode phase62: :lo12: 只许 add 本体, 不许移位并存
                let base = if is_cmp { 2 } else { 3 };
                let mut shift = 0u64;
                let (raw, mod_kind) = parse_expr_mod(c.t(oi), &c.syms,
                    c.pass, mn == "add", false)
                    .ok_or_else(|| format!("{}: bad immediate '{}'", mn, c.t(oi)))?;
                if mod_kind != 0 && c.n() == base + 1 {
                    return Err(format!("{}: :lo12: with shift", mn));
                }
                if c.n() == base + 1 {
                    match parse_shift(c.t(base as usize).as_bytes()) {
                        Some((0, a)) if a == 0 || a == 12 => shift = (a / 12) as u64,
                        _ => return Err(format!("{}: bad shift", mn)),
                    }
                }
                let imm = if (raw as i64) < 0 {
                    let mag = (raw as i64).unsigned_abs();
                    if shift != 0 && mag > 0xFFF {
                        return Err(format!("{}: immediate out of range", mn));
                    }
                    is_sub = !is_sub;
                    if shift != 0 { mag << 12 } else { mag }
                } else if shift != 0 {
                    if raw > 0xFFF {
                        return Err(format!("{}: immediate out of range", mn));
                    }
                    raw << 12
                } else { raw };
                return one(0, &[i64_1 as u64, if is_sub {1} else {0}, s_, rd as u64, i_rn as u64, imm, shift]);
            }
            let (rm,sp3,i64_3) = c.reg(oi)?;
            if sp3 != 0 { return Err(format!("{}: bad register", mn)); }
            let mut shift = 0u64; let mut amt = 0u64;
            if c.n() > if is_cmp {2} else {3} {
                let si = if is_cmp {2} else {3};
                if let Some((opt,a3)) = parse_extend(c.t(si).as_bytes()) {
                    return one(12, &[i64_1 as u64, if is_sub {1} else {0}, s_, opt as u64, a3 as u64,
                                     rm as u64, i_rn as u64, rd as u64]);
                }
                if let Some((t,a)) = parse_shift(c.t(si).as_bytes()) {
                    if t == 3 || a >= if i64_1 != 0 {64} else {32} || sp_any || i64_3 != i64_1 {
                        return Err(format!("{}: bad shift/register", mn));
                    }
                    shift = t as u64; amt = a as u64;
                }
            } else if sp_any {
                if i64_3 != i64_1 { return Err(format!("{}: register width mismatch", mn)); }
                return one(12, &[i64_1 as u64, if is_sub {1} else {0}, s_,
                                 if i64_1 != 0 {3} else {2}, 0,
                                 rm as u64, i_rn as u64, rd as u64]);
            }
            if i64_3 != i64_1 { return Err(format!("{}: register width mismatch", mn)); }
            one(11, &[i64_1 as u64, if is_sub {1} else {0}, s_, shift, amt, rm as u64,
                      i_rn as u64, rd as u64])
        })());
    }
    /* --- 逻辑运算 --- */
    { let h = mnem_lookup(0, mn);
      if h[0] == 1 {
        return hit((|| {
            let is_tst = mn == "tst";
            c.need(if is_tst {2} else {3})?;
            // decode phase57: kind2/10 sf 前置; sp/宽度同 C
            let (mut rd, sp1, i64_1) = c.reg(0)?;
            if sp1 != 0 { return Err(format!("{}: bad register", mn)); }
            let mut rn = rd; rd = 31;
            if !is_tst {
                let (r2,sp2,i64_2) = c.reg(1)?;
                if sp2 != 0 || i64_2 != i64_1 { return Err(format!("{}: bad register", mn)); }
                rn = r2; rd = c.reg(0)?.0;
            }
            let oi = if is_tst {1} else {2};
            if c.t(oi).as_bytes().first() == Some(&b'#') {
                let imm = c.imm(oi)?;
                return one(2, &[i64_1 as u64, h[2], rd as u64, rn as u64, imm]);
            }
            let (rm,sp3,i64_3) = c.reg(oi)?;
            if sp3 != 0 || i64_3 != i64_1 { return Err(format!("{}: bad register", mn)); }
            let mut shift = 0u64; let mut amt = 0u64;
            if c.n() > if is_tst {2} else {3} {
                if let Some((t,a)) = parse_shift(c.t(if is_tst {2} else {3}).as_bytes()) {
                    shift = t as u64; amt = a as u64;
                }
            }
            one(10, &[i64_1 as u64, h[2], h[3], shift, amt, rm as u64, rn as u64, rd as u64])
        })());
      }
    }
    /* --- 移位 (UBFM/SBFM 别名 或 LSLV 家族) --- */
    if matches!(mn, "lsl" | "lsr" | "asr") {
        return hit((|| {
            let typ = if mn=="lsl" {0} else if mn=="lsr" {1} else {2};
            c.need(3)?; let (rd,_,i64_1) = c.reg(0)?; let (rn,_,_) = c.reg(1)?;
            if c.t(2).as_bytes().first() == Some(&b'#') {
                let imm = c.imm(2)?;
                let width: u64 = if i64_1 != 0 {64} else {32};
                let sh = imm;
                if sh >= width { return Err("shift amount too large".into()); }
                let (immr, imms) = if typ == 0 {
                    ((width - sh) & (width - 1), width - 1 - sh)
                } else { (sh, width - 1) };
                let opc = if typ == 2 {0} else {2};
                return one(3, &[i64_1 as u64, opc, rd as u64, rn as u64, immr, imms]);
            }
            let rm = c.reg(2)?.0;
            one(14, &[i64_1 as u64, 8 + typ, rm as u64, rn as u64, rd as u64])
        })());
    }
    /* --- 乘除 --- */
    if mn == "udiv" || mn == "sdiv" {
        return hit((|| {
            c.need(3)?; let (rd,_,i64_1) = c.reg(0)?; let (rn,_,_) = c.reg(1)?;
            let (rm,_,_) = c.reg(2)?;
            one(14, &[i64_1 as u64, if mn=="udiv" {2} else {3}, rm as u64, rn as u64, rd as u64])
        })());
    }
    if matches!(mn, "mul" | "madd" | "msub") {
        return hit((|| {
            let mut ra = 31u32; let sub = mn == "msub";
            c.need(3)?; let (rd,_,i64_1) = c.reg(0)?; let (rn,_,_) = c.reg(1)?;
            let (rm,_,_) = c.reg(2)?;
            if mn == "madd" || sub { c.need(4)?; ra = c.reg(3)?.0; }
            one(15, &[i64_1 as u64, 0, if sub {1} else {0}, rm as u64,
                      ra as u64, rn as u64, rd as u64])
        })());
    }
    /* --- 条件选择 --- */
    { let h = mnem_lookup(1, mn);
      if h[0] == 1 {
        return hit((|| {
            // decode phase57: kind13 sf 前置 (phase45 只同步
            // enc/C, 决策层参数整体错位全族误编); 精确/sp/宽同 C
            if c.n() != 4 { return Err(format!("{}: bad operand count", mn)); }
            let (rd,sp1,i64_1) = c.reg(0)?; let (rn,sp2,i64_2) = c.reg(1)?;
            let (rm,sp3,i64_3) = c.reg(2)?;
            if sp1 != 0 || sp2 != 0 || sp3 != 0 || i64_2 != i64_1 || i64_3 != i64_1 {
                return Err(format!("{}: registers must match width, no sp", mn));
            }
            let cc = cond_code(c.t(3).as_bytes());
            if cc < 0 { return Err(format!("bad condition '{}'", c.t(3))); }
            one(13, &[i64_1 as u64, h[2], h[3], cc as u64, rm as u64, rn as u64, rd as u64])
        })());
      }
      if mn == "cset" || mn == "csetm" {
        return hit((|| {
            if c.n() != 2 { return Err(format!("{}: bad operand count", mn)); }
            let (rd,sp1,i64_1) = c.reg(0)?;
            if sp1 != 0 { return Err(format!("{}: bad register", mn)); }
            let cc = cond_code(c.t(1).as_bytes());
            if cc < 0 { return Err("bad condition".into()); }
            let is_m = mn == "csetm";
            one(13, &[i64_1 as u64, if is_m {1} else {0}, if is_m {0} else {1},
                      (cc ^ 1) as u64, 31, 31, rd as u64])
        })());
      }
      // decode phase57: cinc/cinv/cneg 此前 Rust 全缺 (Miss,
      // 业务链 unknown 拒), 与 C phase45 同口径补齐
      if matches!(mn, "cinc" | "cinv" | "cneg") {
        return hit((|| {
            if c.n() != 3 { return Err(format!("{}: bad operand count", mn)); }
            let (rd,sp1,i64_1) = c.reg(0)?; let (rn,sp2,i64_2) = c.reg(1)?;
            if sp1 != 0 || sp2 != 0 || i64_2 != i64_1 {
                return Err(format!("{}: registers must match width, no sp", mn));
            }
            let cc = cond_code(c.t(2).as_bytes());
            if cc < 0 { return Err("bad condition".into()); }
            let op: u64 = if mn == "cinc" {0} else {1};
            let o2: u64 = if mn == "cinv" {0} else {1};
            one(13, &[i64_1 as u64, op, o2, (cc ^ 1) as u64,
                      rn as u64, rn as u64, rd as u64])
        })());
      }
    }
    /* --- ARMv8.1 LSE 原子内存操作 ---
     * decode phase55: 与 C 同口径精确操作数/括号/无写回/sp
     * 与 w 基址/宽度一致 (此前全过放行); casp/caspt/cast/
     * ldxp/stxp/ldtxr 家族此前 Rust 全缺 (cas 前缀误拒
     * casp/cast, 其余 unknown), 本轮补齐三方同步。 */
    { let h = mnem_lookup(2, mn);
      if h[0] == 1 {
        return hit((|| {
            let (acq, rel, mut sz, st) = (h[5], h[6], h[7], h[3]);
            if st != 0 && acq != 0 {
                return Err(format!("{}: ST* 别名要求 A=0 (Rt=XZR)", mn));
            }
            if !c.rest.contains('[') || c.pre != 0 || c.post != 0 {
                return Err(format!("{}: needs [xn] memory operand, no writeback", mn));
            }
            let (rs, rt, rn, i64_1) = if st != 0 {
                if c.n() != 2 { return Err(format!("{}: too few operands", mn)); }
                let q = c.reg(0)?; let b = c.reg(1)?;
                if q.1 != 0 || (h[8] != 0 && q.2 != 0) {
                    return Err(format!("{}: bad source register", mn));
                }
                if b.2 == 0 || (b.1 == 0 && b.0 == 31) {
                    return Err(format!("{}: base must be x register or sp", mn));
                }
                (q.0, 31u32, b.0, q.2)
            } else {
                if c.n() != 3 { return Err(format!("{}: too few operands", mn)); }
                let q = c.reg(0)?; let t = c.reg(1)?; let b = c.reg(2)?;
                if q.1 != 0 || t.1 != 0 || q.2 != t.2 || (h[8] != 0 && q.2 != 0) {
                    return Err(format!("{}: registers must match width, no sp", mn));
                }
                if b.2 == 0 || (b.1 == 0 && b.0 == 31) {
                    return Err(format!("{}: base must be x register or sp", mn));
                }
                (q.0, t.0, b.0, q.2)
            };
            if h[8] == 0 { sz = if i64_1 != 0 {3} else {2}; }
            one(20, &[sz, acq, rel, rs as u64, h[2], rn as u64, rt as u64])
        })());
      }
    }
    /* --- Load/store exclusive --- */
    { let h = mnem_lookup(3, mn);
      if h[0] == 1 {
        return hit((|| {
            let (acq, rel, mut sz) = (h[5], h[6], h[7]);
            if acq != 0 || rel != 0 {
                return Err(format!("{}: 独占访问无 a/l 后缀 (用 ldaxr/stlxr)", mn));
            }
            if !c.rest.contains('[') || c.pre != 0 || c.post != 0 {
                return Err(format!("{}: needs [xn] memory operand, no writeback", mn));
            }
            let (rs, rt, rn, i64_1, i64_2) = if h[2] != 0 {
                if c.n() != 2 { return Err(format!("{}: too few operands", mn)); }
                let q = c.reg(0)?; let b = c.reg(1)?;
                if q.1 != 0 || (h[8] != 0 && q.2 != 0) {
                    return Err(format!("{}: bad destination register", mn));
                }
                if b.2 == 0 || (b.1 == 0 && b.0 == 31) {
                    return Err(format!("{}: base must be x register or sp", mn));
                }
                (31u32, q.0, b.0, q.2, 0i32)
            } else {
                if c.n() != 3 { return Err(format!("{}: too few operands", mn)); }
                let w = c.reg(0)?; let q = c.reg(1)?; let b = c.reg(2)?;
                if w.1 != 0 || q.1 != 0 || w.2 != 0 || (h[8] != 0 && q.2 != 0) {
                    return Err(format!("{}: status must be w register, no sp", mn));
                }
                if b.2 == 0 || (b.1 == 0 && b.0 == 31) {
                    return Err(format!("{}: base must be x register or sp", mn));
                }
                (w.0, q.0, b.0, 0i32, q.2)
            };
            if h[8] == 0 { sz = if h[2] != 0 { if i64_1 != 0 {3} else {2} }
                               else { if i64_2 != 0 {3} else {2} }; }
            one(21, &[sz, h[2], h[3], rs as u64, rn as u64, rt as u64])
        })());
      }
    }
    /* --- FEAT_LSUI ldtxr/cast/caspt + CASP/LDXP (decode phase55 补) --- */
    if matches!(mn, "ldtxr"|"ldatxr"|"sttxr"|"stltxr") {
        return hit((|| {
            let l = mn.starts_with('l');
            let o0: u32 = if mn == "ldatxr" || mn == "stltxr" {1} else {0};
            if !c.rest.contains('[') || c.pre != 0 || c.post != 0 {
                return Err(format!("{}: needs [xn] memory operand, no writeback", mn));
            }
            if l {
                if c.n() != 2 { return Err(format!("{}: too few operands", mn)); }
                let t = c.reg(0)?; let b = c.reg(1)?;
                if t.1 != 0 || b.2 == 0 || (b.1 == 0 && b.0 == 31) {
                    return Err(format!("{}: bad register/base", mn));
                }
                return Ok(vec![((if t.2 != 0 {3u32} else {2}) << 30) |
                    0x09000000 | (1 << 22) | (31 << 16) | (o0 << 15) |
                    (31 << 10) | (b.0 << 5) | t.0]);
            }
            if c.n() != 3 { return Err(format!("{}: too few operands", mn)); }
            let w = c.reg(0)?; let t = c.reg(1)?; let b = c.reg(2)?;
            if w.1 != 0 || t.1 != 0 || w.2 != 0 ||
               b.2 == 0 || (b.1 == 0 && b.0 == 31) {
                return Err(format!("{}: status must be w register, base x/sp", mn));
            }
            Ok(vec![((if t.2 != 0 {3u32} else {2}) << 30) | 0x09000000 |
                (w.0 << 16) | (o0 << 15) | (31 << 10) | (b.0 << 5) | t.0])
        })());
    }
    if matches!(mn, "caspt"|"caspat"|"casplt"|"caspalt") {
        return hit((|| {
            let acq: u32 = if mn == "caspat" || mn == "caspalt" {1} else {0};
            let rel: u32 = if mn == "casplt" || mn == "caspalt" {1} else {0};
            if !c.rest.contains('[') || c.pre != 0 || c.post != 0 {
                return Err(format!("{}: needs [xn] memory operand, no writeback", mn));
            }
            if c.n() != 5 { return Err(format!("{}: too few operands", mn)); }
            let r: Vec<(u32,i32,i32)> = (0..5).map(|i| c.reg(i)).collect::<Result<_,_>>()?;
            if r[..4].iter().any(|q| q.1 != 0 || q.2 == 0) ||
               r[4].2 == 0 || (r[4].1 == 0 && r[4].0 == 31) ||
               r[0].0 & 1 != 0 || r[2].0 & 1 != 0 ||
               r[1].0 != r[0].0 + 1 || r[3].0 != r[2].0 + 1 ||
               r[0].0 > 30 || r[2].0 > 30 {
                return Err("caspt: X reg pair must be even/contiguous".into());
            }
            Ok(vec![0x49800000 | (acq << 22) | (r[0].0 << 16) |
                (rel << 15) | (31 << 10) | (r[4].0 << 5) | r[2].0])
        })());
    }
    if matches!(mn, "cast"|"casat"|"caslt"|"casalt") {
        return hit((|| {
            let acq: u32 = if mn == "casat" || mn == "casalt" {1} else {0};
            let rel: u32 = if mn == "caslt" || mn == "casalt" {1} else {0};
            if !c.rest.contains('[') || c.pre != 0 || c.post != 0 {
                return Err(format!("{}: needs [xn] memory operand, no writeback", mn));
            }
            if c.n() != 3 { return Err(format!("{}: too few operands", mn)); }
            let q = c.reg(0)?; let t = c.reg(1)?; let b = c.reg(2)?;
            if q.1 != 0 || t.1 != 0 || q.2 == 0 || t.2 == 0 ||
               b.2 == 0 || (b.1 == 0 && b.0 == 31) {
                return Err("cast: only x form exists, base x/sp".into());
            }
            Ok(vec![0xc9800000 | (acq << 22) | (q.0 << 16) |
                (rel << 15) | (31 << 10) | (b.0 << 5) | t.0])
        })());
    }
    if mn.starts_with("casp") {
        return hit((|| {
            let (ok, acq, rel, _sz, fixed) = suffix_ok(&mn[4..], 3);
            if !ok || fixed != 0 { return Err("bad CASP suffix".into()); }
            if !c.rest.contains('[') || c.pre != 0 || c.post != 0 {
                return Err(format!("{}: needs [xn] memory operand, no writeback", mn));
            }
            if c.n() != 5 { return Err(format!("{}: too few operands", mn)); }
            let r: Vec<(u32,i32,i32)> = (0..5).map(|i| c.reg(i)).collect::<Result<_,_>>()?;
            if r[..4].iter().any(|q| q.1 != 0) ||
               r[4].2 == 0 || (r[4].1 == 0 && r[4].0 == 31) ||
               r[0].0 & 1 != 0 || r[2].0 & 1 != 0 ||
               r[1].0 != r[0].0 + 1 || r[3].0 != r[2].0 + 1 ||
               r[0].0 > 30 || r[2].0 > 30 ||
               r[1].2 != r[0].2 || r[2].2 != r[0].2 || r[3].2 != r[0].2 {
                return Err("casp: reg pair must be even/contiguous".into());
            }
            Ok(vec![((if r[0].2 != 0 {1u32} else {0}) << 30) |
                (0x08 << 24) | (acq << 22) | (1 << 21) | (r[0].0 << 16) |
                (rel << 15) | (31 << 10) | (r[4].0 << 5) | r[2].0])
        })());
    }
    if matches!(mn, "ldxp"|"ldaxp"|"stxp"|"stlxp") {
        return hit((|| {
            let l = mn.starts_with('l');
            let o0: u32 = if mn == "ldaxp" || mn == "stlxp" {1} else {0};
            if !c.rest.contains('[') || c.pre != 0 || c.post != 0 {
                return Err(format!("{}: needs [xn] memory operand, no writeback", mn));
            }
            if l {
                if c.n() != 3 { return Err(format!("{}: too few operands", mn)); }
                let t = c.reg(0)?; let t2 = c.reg(1)?; let b = c.reg(2)?;
                if t.1 != 0 || t2.1 != 0 || t.2 != t2.2 ||
                   b.2 == 0 || (b.1 == 0 && b.0 == 31) {
                    return Err(format!("{}: reg pair width mismatch/base", mn));
                }
                return Ok(vec![((if t.2 != 0 {3u32} else {2}) << 30) |
                    (0x08 << 24) | (1 << 22) | (1 << 21) | (31 << 16) |
                    (o0 << 15) | (t2.0 << 10) | (b.0 << 5) | t.0]);
            }
            if c.n() != 4 { return Err(format!("{}: too few operands", mn)); }
            let w = c.reg(0)?; let t = c.reg(1)?; let t2 = c.reg(2)?;
            let b = c.reg(3)?;
            if w.1 != 0 || t.1 != 0 || t2.1 != 0 || w.2 != 0 ||
               t.2 != t2.2 || b.2 == 0 || (b.1 == 0 && b.0 == 31) {
                return Err(format!("{}: status w, reg pair width mismatch/base", mn));
            }
            Ok(vec![((if t.2 != 0 {3u32} else {2}) << 30) | (0x08 << 24) |
                (1 << 21) | (w.0 << 16) | (o0 << 15) | (t2.0 << 10) |
                (b.0 << 5) | t.0])
        })());
    }
    /* --- Compare and swap --- */
    if mn.as_bytes().get(..3) == Some(b"cas") {
        return hit((|| {
            let (ok, acq, rel, sz0, fixed) = suffix_ok(&mn[3..], 3);
            let mut sz = sz0 as u64;
            if !ok { return Err("bad CAS suffix".into()); }
            if !c.rest.contains('[') || c.pre != 0 || c.post != 0 {
                return Err(format!("{}: needs [xn] memory operand, no writeback", mn));
            }
            if c.n() != 3 { return Err(format!("{}: too few operands", mn)); }
            let q = c.reg(0)?; let t = c.reg(1)?; let b = c.reg(2)?;
            if q.1 != 0 || t.1 != 0 || q.2 != t.2 ||
               (fixed != 0 && q.2 != 0) ||
               b.2 == 0 || (b.1 == 0 && b.0 == 31) {
                return Err(format!("{}: registers must match width, no sp, base x/sp", mn));
            }
            if fixed == 0 { sz = if q.2 != 0 {3} else {2}; }
            one(22, &[sz, acq as u64, rel as u64, q.0 as u64, b.0 as u64, t.0 as u64])
        })());
    }
    /* --- ordered/RCpc 家族 (decode phase56: 此前三方汇编
     * 全缺 unknown, 反汇编/执行却有, 往返断裂) --- */
    { const ORD: &[(&str, u32, i32)] = &[
        ("ldar",0x08DFFC00,-1),("ldarb",0x08DFFC00,0),("ldarh",0x08DFFC00,1),
        ("stlr",0x089FFC00,-1),("stlrb",0x089FFC00,0),("stlrh",0x089FFC00,1),
        ("ldlar",0x08DF7C00,-1),("ldlarb",0x08DF7C00,0),("ldlarh",0x08DF7C00,1),
        ("stllr",0x089F7C00,-1),("stllrb",0x089F7C00,0),("stllrh",0x089F7C00,1),
        ("ldapr",0x38BFC000,-1),("ldaprb",0x38BFC000,0),("ldaprh",0x38BFC000,1)];
      const UNC: &[(&str, i32, u32)] = &[
        ("ldapur",-1,1),("ldapurb",0,1),("ldapurh",1,1),
        ("ldapursb",0,2),("ldapursh",1,2),("ldapursw",2,3),
        ("stlur",-1,0),("stlurb",0,0),("stlurh",1,0)];
      let ord = ORD.iter().find(|e| e.0 == mn);
      let unc = UNC.iter().find(|e| e.0 == mn);
      if ord.is_some() || unc.is_some() {
        return hit((|| {
            if !c.rest.contains('[') || c.pre != 0 || c.post != 0 {
                return Err(format!("{}: needs [xn] memory operand, no writeback", mn));
            }
            if c.n() != 2 && c.n() != 3 {
                return Err(format!("{}: too few operands", mn));
            }
            let t = c.reg(0)?; let b = c.reg(1)?;
            let mut o: i64 = 0;
            if c.n() == 3 {
                if !c.t(2).starts_with('#') {
                    return Err(format!("{}: bad offset '{}'", mn, c.t(2)));
                }
                o = c.imm(2)? as i64;
            }
            let fsz = if let Some(e) = ord { e.2 } else { unc.unwrap().1 };
            let is_sw = unc.map_or(false, |e| e.2 == 3);
            let signed = unc.map_or(false, |e| e.2 >= 2);
            if t.1 != 0 || (fsz >= 0 && t.2 != 0 && !signed) ||
               (is_sw && t.2 == 0) ||
               b.2 == 0 || (b.1 == 0 && b.0 == 31) {
                return Err(format!("{}: bad register/base", mn));
            }
            let sz = if fsz >= 0 { fsz as u32 }
                     else if t.2 != 0 { 3 } else { 2 };
            if let Some(e) = ord {
                if o != 0 {
                    return Err(format!("{}: index must be absent or #0", mn));
                }
                return Ok(vec![(sz << 30) | e.1 | (b.0 << 5) | t.0]);
            }
            if o < -256 || o > 255 {
                return Err(format!("{}: offset {} out of range [-256,255]", mn, o));
            }
            let opc = match unc.unwrap().2 {
                2 => if t.2 != 0 { 2 } else { 3 },
                3 => 2,
                v => v,
            };
            Ok(vec![(sz << 30) | 0x19000000 | (opc << 22) |
                (((o as u32) & 0x1FF) << 12) | (b.0 << 5) | t.0])
        })());
      }
    }
    /* --- 加载存储 --- */
    { let h = mnem_lookup(4, mn);
      if h[0] == 1 {
        return hit((|| {
            // decode phase53: 与 C 单寄存器访存同口径。此前
            // Rust 镜像宽度不修正 (ldr w 误编 x)、寄存器偏移
            // option 恒 lsl、FP 标量全拒、sp/w 基址与多余
            // 操作数过放行、负/未对齐偏移不退 unscaled。
            let (mut size, mut opc) = (h[2], h[3]);
            let is_ldur = mn == "ldur"; let is_stur = mn == "stur";
            let is_unscaled = is_ldur || is_stur ||
                matches!(mn, "ldurb"|"sturb"|"ldurh"|"sturh"|
                         "ldursb"|"ldursh"|"ldursw");
            let is_tr = mn.starts_with("ldtr") || mn.starts_with("sttr");
            // FP/SIMD 标量 b/h/s/d/q (只 ldr/str/ldur/stur)
            let vreg = if c.n() >= 1 &&
                matches!(mn, "ldr"|"str"|"ldur"|"stur") {
                let t = c.t(0).as_bytes();
                if t.len() >= 2 && b"bhsdq".contains(&t[0]) &&
                   t[1..].iter().all(|b| b.is_ascii_digit()) {
                    let v: u32 = c.t(0)[1..].parse().unwrap_or(99);
                    if v <= 31 { Some((t[0], v)) } else { None }
                } else { None }
            } else { None };
            if let Some((letter, v)) = vreg {
                let load = opc & 1;
                let (vsize, vopc, vscale): (u64, u64, u64) = match letter {
                    b'b' => (0, load, 0), b'h' => (1, load, 1),
                    b's' => (2, load, 2), b'd' => (3, load, 3),
                    _ => (0, if load != 0 {3} else {2}, 4),
                };
                if c.n() == 2 && !c.rest.contains('[') {
                    if mn != "ldr" || letter == b'b' || letter == b'h' {
                        return Err(format!("{}: no {} literal form", mn,
                                           letter as char));
                    }
                    let t = parse_expr(c.t(1), &c.syms, c.pass).ok_or_else(||
                        format!("{}: unknown literal label '{}'", mn, c.t(1)))?;
                    let off = (t as i64).wrapping_sub(c.pos as i64);
                    if off & 3 != 0 || !(-(1 << 20)..(1 << 20)).contains(&off) {
                        return Err(format!("{}: literal offset out of range", mn));
                    }
                    let lc: u32 = match letter { b's' => 0, b'd' => 1, _ => 2 };
                    return Ok(vec![(lc << 30) | (0x18 << 24) | (1 << 26) |
                        ((((off as u64) >> 2) as u32 & 0x7ffff) << 5) | v]);
                }
                if !c.rest.contains('[') {
                    return Err(format!("{}: needs [xn] memory operand", mn));
                }
                c.need(2)?;
                let (rn, sp2, i64_2) = c.reg(1)?;
                if i64_2 == 0 || (sp2 == 0 && rn == 31) {
                    return Err(format!("{}: base must be x register or sp", mn));
                }
                if (is_ldur || is_stur) && (c.pre != 0 || c.post != 0) {
                    return Err(format!("{}: no writeback form", mn));
                }
                let base = ((vsize as u32) << 30) | (0x38 << 24) |
                           (1 << 26) | ((vopc as u32) << 22);
                let mut o = 0i64;
                if c.n() >= 3 {
                    if c.t(2).starts_with('#') || c.t(2).starts_with(':') {
                        if c.n() > 3 {
                            return Err(format!("{}: too many operands", mn));
                        }
                        // decode phase62: :lo12: 只 unsigned 形
                        let (v, mod_kind) = parse_expr_mod(c.t(2),
                            &c.syms, c.pass, true, false)
                            .ok_or("bad offset")?;
                        o = v as i64;
                        if mod_kind != 0 && (c.pre != 0 || c.post != 0 ||
                            is_ldur || is_stur ||
                            o & ((1i64 << vscale) - 1) != 0) {
                            return Err(format!("{}: bad :lo12: form", mn));
                        }
                    } else {
                        if is_ldur || is_stur {
                            return Err(format!("{}: imm9 only", mn));
                        }
                        if c.pre != 0 || c.post != 0 || c.n() > 4 {
                            return Err(format!("{}: bad register-offset form", mn));
                        }
                        let (rm, sp3, i64_3) = c.reg(2)?;
                        if sp3 != 0 {
                            return Err(format!("{}: bad offset register", mn));
                        }
                        let (opt, sbit) = ldst_regoff(c, vscale, i64_3)?;
                        return Ok(vec![base | (1 << 21) | (rm << 16) |
                            ((opt as u32) << 13) | ((sbit as u32) << 12) |
                            (2 << 10) | (rn << 5) | v]);
                    }
                }
                let sub: u64 = if is_ldur || is_stur { 0 }
                    else if c.post != 0 { 1 }
                    else if c.pre != 0 { 3 }
                    else if o >= 0 && (o & ((1i64 << vscale) - 1)) == 0 &&
                            (o >> vscale) <= 0xfff { 4 }
                    else if (-256..=255).contains(&o) { 0 }
                    else { return Err(format!("{}: offset {} out of range", mn, o)); };
                if sub == 4 {
                    return Ok(vec![base | (1 << 24) |
                        (((o >> vscale) as u32) << 10) | (rn << 5) | v]);
                }
                if !(-256..=255).contains(&o) {
                    return Err(format!("{}: offset {} out of range", mn, o));
                }
                return Ok(vec![base | ((((o as u64) & 0x1ff) as u32) << 12) |
                    ((sub as u32) << 10) | (rn << 5) | v]);
            }
            if c.n() == 2 && !c.rest.contains('[') {
                // decode phase52: 只 ldr/ldrsw literal, sp/ldrsw w
                // 拒绝; lc 按目标宽度 (此前 ldr w 误编 ldr x)
                if mn != "ldr" && mn != "ldrsw" {
                    return Err(format!("{}: no literal form", mn));
                }
                let (rd, sp1, i64_1) = c.reg(0)?;
                if sp1 != 0 || (mn == "ldrsw" && i64_1 == 0) {
                    return Err(format!("{}: bad literal destination", mn));
                }
                let t = parse_expr(c.t(1), &c.syms, c.pass).ok_or_else(||
                    format!("{}: unknown literal label '{}'", mn, c.t(1)))?;
                let lc = if mn == "ldrsw" {2} else if i64_1 != 0 {1} else {0};
                return one(18, &[lc, rd as u64, (t as i64).wrapping_sub(c.pos as i64) as u64]);
            }
            if !c.rest.contains('[') {
                return Err(format!("{}: needs [xn] memory operand", mn));
            }
            c.need(2)?;
            let (rd, sp1, i64_1) = c.reg(0)?;
            let (rn, sp2, i64_2) = c.reg(1)?;
            if sp1 != 0 {
                return Err(format!("{}: bad destination register", mn));
            }
            if i64_2 == 0 || (sp2 == 0 && rn == 31) {
                return Err(format!("{}: base must be x register or sp", mn));
            }
            if matches!(mn, "ldr"|"str"|"ldur"|"stur"|"ldtr"|"sttr") {
                size = if i64_1 != 0 {3} else {2};
            } else if matches!(mn, "ldrsb"|"ldrsh"|"ldtrsb"|"ldtrsh"|
                               "ldursb"|"ldursh") {
                opc = if i64_1 != 0 {2} else {3};
            } else if matches!(mn, "ldrsw"|"ldtrsw"|"ldursw") {
                if i64_1 == 0 {
                    return Err(format!("{}: requires x register", mn));
                }
            } else if i64_1 != 0 {
                return Err(format!("{}: requires w register", mn));
            }
            if (is_tr || is_unscaled) && (c.post != 0 || c.pre != 0) {
                return Err(format!("{}: no writeback form", mn));
            }
            let mut o = 0i64;
            if c.n() >= 3 {
                if c.t(2).starts_with('#') || c.t(2).starts_with(':') {
                    if c.n() > 3 {
                        return Err(format!("{}: too many operands", mn));
                    }
                    // decode phase62: :lo12: 只 unsigned 形
                    let (v, mod_kind) = parse_expr_mod(c.t(2),
                        &c.syms, c.pass, true, false)
                        .ok_or("bad offset")?;
                    o = v as i64;
                    if mod_kind != 0 && (c.pre != 0 || c.post != 0 ||
                        is_tr || is_unscaled ||
                        o & ((1i64 << size) - 1) != 0) {
                        return Err(format!("{}: bad :lo12: form", mn));
                    }
                } else {
                    if is_tr || is_unscaled {
                        return Err(format!("{}: imm9 only", mn));
                    }
                    if c.pre != 0 || c.post != 0 || c.n() > 4 {
                        return Err(format!("{}: bad register-offset form", mn));
                    }
                    let (rm, sp3, i64_3) = c.reg(2)?;
                    if sp3 != 0 {
                        return Err(format!("{}: bad offset register", mn));
                    }
                    let (opt, sbit) = ldst_regoff(c, size, i64_3)?;
                    return one(17, &[size, opc, rd as u64, rn as u64,
                                     rm as u64, opt, sbit]);
                }
            }
            let sub: u64 = if is_tr { 2 }
                else if is_unscaled { 0 }
                else if c.post != 0 { 1 }
                else if c.pre != 0 { 3 }
                else if o >= 0 && (o & ((1i64 << size) - 1)) == 0 &&
                        (o >> size) <= 0xfff { 4 }
                else if (-256..=255).contains(&o) { 0 }
                else { return Err(format!("{}: offset {} out of range", mn, o)); };
            one(16, &[size, opc, rd as u64, rn as u64, o as u64, sub])
        })());
      }
    }
    if matches!(mn, "ldp"|"stp"|"ldnp"|"stnp"|"ldpsw") {
        return hit((|| {
            // decode phase54: 与 C pair 同口径。此前 Rust 只有
            // 整数 ldp/stp (ldnp/stnp/ldpsw/FP pair 全 Miss),
            // 且 sp/w 基址、多余操作数、无括号、load 同寄存
            // 器、写回基址冲突全过放行。
            let load = mn.starts_with('l');
            let nontemp = mn == "ldnp" || mn == "stnp";
            c.need(3)?;
            if !c.rest.contains('[') {
                return Err(format!("{}: needs [xn] memory operand", mn));
            }
            if c.n() > 4 {
                return Err(format!("{}: too many operands", mn));
            }
            if nontemp && (c.post != 0 || c.pre != 0) {
                return Err(format!("{}: no writeback form", mn));
            }
            let mode: u64 = if nontemp { 0 }
                else if c.post != 0 { 1 }
                else if c.pre != 0 { 3 } else { 2 };
            let mut o = 0i64;
            if c.n() >= 4 {
                let v = parse_expr(c.t(3), &c.syms, c.pass)
                    .ok_or("bad pair offset")?;
                o = v as i64;
            }
            // FP/SIMD pair S/D/Q (ldpsw 无 FP 形)
            let vreg = |i: usize| -> Option<(u8, u32)> {
                let t = c.t(i).as_bytes();
                if t.len() >= 2 && b"sdq".contains(&t[0]) &&
                   t[1..].iter().all(|b| b.is_ascii_digit()) {
                    let v: u32 = c.t(i)[1..].parse().unwrap_or(99);
                    if v <= 31 { return Some((t[0], v)); }
                }
                None
            };
            if let Some((letter, v1)) = vreg(0) {
                if mn == "ldpsw" {
                    return Err("ldpsw: requires x registers".into());
                }
                let (l2, v2) = vreg(1).ok_or_else(||
                    format!("{}: pair registers must both be {}",
                            mn, letter as char))?;
                if l2 != letter {
                    return Err(format!(
                        "{}: pair registers must both be {}",
                        mn, letter as char));
                }
                if load && !nontemp && v1 == v2 {
                    return Err(format!(
                        "{}: pair registers must differ", mn));
                }
                let (rn, sp3, i64_3) = c.reg(2)?;
                if i64_3 == 0 || (sp3 == 0 && rn == 31) {
                    return Err(format!(
                        "{}: base must be x register or sp", mn));
                }
                let popc: u32 = match letter { b's' => 0, b'd' => 1, _ => 2 };
                let scale: i64 = 4 << popc;
                let imm7 = o / scale;
                if o % scale != 0 || !(-64..=63).contains(&imm7) {
                    return Err(format!("pair offset {} out of range", o));
                }
                return Ok(vec![(popc << 30) | (0x28 << 24) | (1 << 26) |
                    ((mode as u32) << 23) | ((load as u32) << 22) |
                    ((((imm7 as u64) & 0x7f) as u32) << 15) |
                    (v2 << 10) | (rn << 5) | v1]);
            }
            let (rd, sp1, i64_1) = c.reg(0)?;
            let (rt2, sp2, i64_2) = c.reg(1)?;
            let (rn, sp3, i64_3) = c.reg(2)?;
            if sp1 != 0 || sp2 != 0 {
                return Err(format!("{}: bad pair register", mn));
            }
            if i64_3 == 0 || (sp3 == 0 && rn == 31) {
                return Err(format!(
                    "{}: base must be x register or sp", mn));
            }
            if i64_1 != i64_2 {
                return Err(format!(
                    "{}: pair register width mismatch", mn));
            }
            if load && !nontemp && rd == rt2 {
                return Err(format!("{}: pair registers must differ", mn));
            }
            if (c.post != 0 || c.pre != 0) && sp3 == 0 &&
               (rd == rn || rt2 == rn) {
                return Err(format!(
                    "{}: writeback base in pair registers", mn));
            }
            let popc: u64 = if mn == "ldpsw" {
                if i64_1 == 0 {
                    return Err("ldpsw: requires x registers".into());
                }
                1
            } else if i64_1 != 0 { 2 } else { 0 };
            one(19, &[popc, mode, if load {1} else {0},
                      o as u64, rt2 as u64, rn as u64, rd as u64])
        })());
    }
    Dec::Miss
}

/// C ABI: 指令分派决策 (第一~二片)。
/// # Safety
/// mn/rest 为 NUL 结尾 C 字符串; sym_names 指向 nsym 个 NUL 结尾字符串
/// 指针, sym_vals 指向 nsym 个 u64 (is_const?val:addr); out 指向单个
/// UkRsInstrOut。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_asm_instr(
    mn: *const c_char, rest: *const c_char, pass: c_int, pos: u64,
    sym_names: *const *const c_char, sym_vals: *const u64, nsym: usize,
    out: *mut UkRsInstrOut,
) -> c_int {
    catch_unwind(|| {
        if mn.is_null() || rest.is_null() || out.is_null() { return -99; } // phase153 无符号数上限
        let mn_s = match CStr::from_ptr(mn).to_str() { Ok(x) => x, Err(_) => return -99 };
        let rest_s = match CStr::from_ptr(rest).to_str() { Ok(x) => x, Err(_) => return -99 };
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
        // FIX56: 超长 token 不截断别名; FIX62: 回 rc=2 与未知
        // 助记符 Miss (rc=1) 区分, C 侧回落 asm_instruction_c
        // 全长面 (此前 rc=1 被报 unknown mnemonic, fix52-54
        // 长操作数整二进制与 C 分叉)。
        let p = match prep(rest_s.as_bytes()) {
            Some(p) => p,
            None => { let mut o = UkRsInstrOut::default(); o.rc = 2;
                      unsafe { *out = o; } return 0; }
        };
        let mut tok = Vec::new();
        for k in 0..p.n as usize { tok.push(cstr_tok(&p, k)); }
        let c = Ctx { mn: mn_s, rest: rest_s, pass, pos, syms, tok, pre: p.pre, post: p.post };
        let mut o = UkRsInstrOut::default();
        match decide(&c) {
            Dec::Miss => { o.rc = 1; }
            Dec::Hit(Ok(ws)) => {
                o.rc = 0; o.nwords = ws.len().min(16) as u32;
                for (i, w) in ws.iter().take(16).enumerate() { o.words[i] = *w; }
            }
            Dec::Hit(Err(e)) => {
                o.rc = -1;
                let z = e.as_bytes(); let k = z.len().min(255);
                unsafe {
                    std::ptr::copy_nonoverlapping(z.as_ptr(), o.err.as_mut_ptr() as *mut u8, k);
                    o.err[k] = 0;
                }
            }
        }
        let _ = (c.pre, c.post);
        unsafe { *out = o; }
        0
    }).unwrap_or(-99)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn q(mn: &str, rest: &str, pass: i32, pos: u64) -> UkRsInstrOut {
        let mut m = mn.as_bytes().to_vec(); m.push(0);
        let mut r = rest.as_bytes().to_vec(); r.push(0);
        let mut o = UkRsInstrOut::default();
        unsafe { uk_rs_asm_instr(m.as_ptr() as *const c_char, r.as_ptr() as *const c_char,
                                 pass, pos, std::ptr::null(), std::ptr::null(), 0, &mut o); }
        o
    }
    #[test]
    fn nop_and_svc() {
        assert_eq!(q("nop","",1,0).words[0], 0xD503201F);
        let o = q("svc","#0x80",1,0);
        assert_eq!(o.words[0], 0xD4000001 | (0x80 << 5));
    }
    #[test]
    fn ret_default() { assert_eq!(q("ret","",1,0).words[0], 0xD65F03C0); }
    #[test]
    fn mov_multi() {
        let o = q("mov","x0, #0x1122334455667788",1,0);
        assert_eq!(o.rc, 0); assert_eq!(o.nwords, 4);
    }
    #[test]
    fn miss() { assert_eq!(q("zzz_unknown","x0, x1",1,0).rc, 1); }
    #[test]
    fn long_token_fallback_fix62() {
        // 超长 token 回 rc=2 交 C 全长面, 不冒充未知助记符 rc=1
        let rest = format!("x0, x1, x2, lsl{}#3", " ".repeat(3000));
        assert_eq!(q("add", &rest, 1, 0).rc, 2);
        assert_eq!(q("add", "x0, x1, x2, lsl #3", 1, 0).rc, 0);
    }
    #[test]
    fn second_slice() {
        assert_eq!(q("ldr","x0, [x1]",1,0).rc, 0);
        assert_eq!(q("and","x0, x1, x2",1,0).rc, 0);
        assert_eq!(q("ldadd","x0, x1, [x2]",1,0).rc, 0);
    }
    #[test]
    fn ldst_phase53() {
        // 未对齐退 unscaled / ldurb 家族 / w 宽 / 寄存器偏移
        assert_eq!(q("ldr","x0, [x1, #4]",1,0).words[0], 0xF8404020);
        assert_eq!(q("ldurb","w0, [x1, #-1]",1,0).words[0], 0x385FF020);
        assert_eq!(q("ldr","w0, [x1]",1,0).words[0], 0xB9400020);
        assert_eq!(q("ldr","x0, [x1, w2, uxtw #3]",1,0).words[0], 0xF8625820);
        assert_eq!(q("ldr","s0, [x1, #-4]",1,0).words[0], 0xBC5FC020);
        assert_eq!(q("ldr","sp, [x1]",1,0).rc, -1);
        assert_eq!(q("ldur","x0, [x1], #8",1,0).rc, -1);
        assert_eq!(q("ldr","x0, [x1, #8, x2]",1,0).rc, -1);
    }
    #[test]
    fn pair_phase54() {
        // ldnp/stnp/ldpsw/FP pair 此前全 Miss; 校验同 C
        assert_eq!(q("ldnp","x0, x1, [x2, #16]",1,0).words[0], 0xA8410440);
        assert_eq!(q("stnp","w0, w1, [sp, #-8]",1,0).words[0], 0x283F07E0);
        assert_eq!(q("ldpsw","x0, x1, [x2], #16",1,0).words[0], 0x68C20440);
        assert_eq!(q("ldp","q0, q1, [x2, #32]",1,0).words[0], 0xAD410440);
        assert_eq!(q("ldp","s0, s1, [x2, #8]",1,0).words[0], 0x2D410440);
        assert_eq!(q("ldnp","x0, x0, [x2]",1,0).rc, 0);
        assert_eq!(q("ldp","sp, x1, [x2]",1,0).rc, -1);
        assert_eq!(q("ldp","x0, x1, [w2]",1,0).rc, -1);
        assert_eq!(q("ldnp","x0, x1, [x2], #16",1,0).rc, -1);
        assert_eq!(q("ldpsw","s0, s1, [x2]",1,0).rc, -1);
        assert_eq!(q("ldp","x0, x0, [x2]",1,0).rc, -1);
        assert_eq!(q("ldp","x2, x3, [x2, #16]!",1,0).rc, -1);
        assert_eq!(q("ldp","x0, x1, [x2, #16, x3]",1,0).rc, -1);
    }
    #[test]
    fn excl_lse_phase55() {
        // casp/caspt/cast/ldxp/ldtxr 此前全缺; 校验同 C
        assert_eq!(q("ldadd","x0, x1, [x2]",1,0).words[0], 0xF8200041);
        assert_eq!(q("stadd","x0, [x2]",1,0).words[0], 0xF820005F);
        assert_eq!(q("ldxr","x0, [x2]",1,0).words[0], 0xC85F7C40);
        assert_eq!(q("cas","x0, x1, [x2]",1,0).words[0], 0xC8A07C41);
        assert_eq!(q("casp","x0, x1, x2, x3, [x4]",1,0).words[0], 0x48207C82);
        assert_eq!(q("caspal","w0, w1, w2, w3, [sp]",1,0).words[0], 0x0860FFE2);
        assert_eq!(q("caspt","x0, x1, x2, x3, [x4]",1,0).words[0], 0x49807C82);
        assert_eq!(q("cast","x0, x1, [x2]",1,0).words[0], 0xC9807C41);
        assert_eq!(q("ldxp","x0, x1, [x2]",1,0).words[0], 0xC87F0440);
        assert_eq!(q("stxp","w0, x1, x2, [x3]",1,0).words[0], 0xC8200861);
        assert_eq!(q("ldtxr","x0, [x2]",1,0).words[0], 0xC95F7C40);
        assert_eq!(q("ldadd","sp, x1, [x2]",1,0).rc, -1);
        assert_eq!(q("ldadd","x0, x1, [w2]",1,0).rc, -1);
        assert_eq!(q("ldadd","w0, x1, [x2]",1,0).rc, -1);
        assert_eq!(q("ldaddb","x0, x1, [x2]",1,0).rc, -1);
        assert_ne!(q("ldaddaa","x0, x1, [x2]",1,0).rc, 0); // Miss, C 侧 unknown 拒
        assert_eq!(q("stadd","x0, x1, [x2]",1,0).rc, -1);
        assert_eq!(q("stxr","x0, x1, [x2]",1,0).rc, -1);
        assert_eq!(q("ldxrb","x0, [x2]",1,0).rc, -1);
        assert_eq!(q("cas","x0, x1, x2",1,0).rc, -1);
        assert_eq!(q("casp","x0, w1, x2, x3, [x4]",1,0).rc, -1);
        assert_eq!(q("ldxp","sp, x1, [x2]",1,0).rc, -1);
        assert_eq!(q("stxp","x0, x1, x2, [x3]",1,0).rc, -1);
    }
    #[test]
    fn ordered_rcpc_phase56() {
        // ldar/stlr/ldlar/stllr/ldapr/ldapur/stlur 此前全缺
        assert_eq!(q("ldar","x0, [x2]",1,0).words[0], 0xC8DFFC40);
        assert_eq!(q("ldarb","w0, [sp]",1,0).words[0], 0x08DFFFE0);
        assert_eq!(q("stlrh","w0, [x2]",1,0).words[0], 0x489FFC40);
        assert_eq!(q("ldlar","x0, [x2]",1,0).words[0], 0xC8DF7C40);
        assert_eq!(q("stllr","w0, [x2]",1,0).words[0], 0x889F7C40);
        assert_eq!(q("ldapr","x0, [x2]",1,0).words[0], 0xF8BFC040);
        assert_eq!(q("ldapur","x0, [x2, #8]",1,0).words[0], 0xD9408040);
        assert_eq!(q("ldapur","w0, [x2, #-8]",1,0).words[0], 0x995F8040);
        assert_eq!(q("ldapursb","w0, [x2]",1,0).words[0], 0x19C00040);
        assert_eq!(q("ldapursw","x0, [x2]",1,0).words[0], 0x99800040);
        assert_eq!(q("stlur","x0, [x2, #255]",1,0).words[0], 0xD90FF040);
        assert_eq!(q("ldar","x0, [x2, #8]",1,0).rc, -1);
        assert_eq!(q("ldapur","x0, [x2, #256]",1,0).rc, -1);
        assert_eq!(q("ldarb","x0, [x2]",1,0).rc, -1);
        assert_eq!(q("ldar","sp, [x2]",1,0).rc, -1);
        assert_eq!(q("ldar","x0, [w2]",1,0).rc, -1);
        assert_eq!(q("ldapur","x0, [x2], #8",1,0).rc, -1);
        assert_eq!(q("ldapursw","w0, [x2]",1,0).rc, -1);
    }
    #[test]
    fn sf_prepend_phase57() {
        // kind0/1/2/10/11/12/13 sf 前置漏同步: 参数整体错位,
        // w 形与 x 形全误编; cinc/cinv/cneg 此前全缺
        assert_eq!(q("add","w0, w1, #5",1,0).words[0], 0x11001420);
        assert_eq!(q("add","x0, x1, x2",1,0).words[0], 0x8B020020);
        assert_eq!(q("add","w0, w1, w2, uxtw",1,0).words[0], 0x0B224020);
        assert_eq!(q("cmp","sp, x1",1,0).words[0], 0xEB2163FF);
        assert_eq!(q("movz","w0, #5",1,0).words[0], 0x528000A0);
        assert_eq!(q("mov","w0, w1",1,0).words[0], 0x2A0103E0);
        assert_eq!(q("mov","sp, x1",1,0).words[0], 0x9100003F);
        assert_eq!(q("and","w0, w1, w2",1,0).words[0], 0x0A020020);
        assert_eq!(q("and","w0, w1, #0xff",1,0).words[0], 0x12001C20);
        assert_eq!(q("csel","x0, x1, x2, eq",1,0).words[0], 0x9A820020);
        assert_eq!(q("csel","w0, w1, w2, ne",1,0).words[0], 0x1A821020);
        assert_eq!(q("cset","w0, eq",1,0).words[0], 0x1A9F17E0);
        assert_eq!(q("cinc","x0, x1, eq",1,0).words[0], 0x9A811420);
        assert_eq!(q("cinv","w0, w1, lt",1,0).words[0], 0x5A81A020);
        assert_eq!(q("cneg","x0, x1, ge",1,0).words[0], 0xDA81B420);
        assert_eq!(q("csel","sp, x1, x2, eq",1,0).rc, -1);
        assert_eq!(q("csel","x0, w1, x2, eq",1,0).rc, -1);
        assert_eq!(q("cinc","x0, x1, eq, x2",1,0).rc, -1);
        assert_eq!(q("movz","w0, #5, lsl #32",1,0).rc, -1);
        assert_eq!(q("add","x0, w1, #5",1,0).rc, -1);
    }
    #[test]
    fn mov_add_imm_phase61() {
        // mov 优选形 + add 负立即数翻转/lsl12 同 C phase49/clang
        assert_eq!(q("mov","x0, #0xffff0000",1,0).nwords, 1); assert_eq!(q("mov","x0, #0xffff0000",1,0).words[0], 0xD2BFFFE0);
        assert_eq!(q("mov","x0, #-1",1,0).nwords, 1); assert_eq!(q("mov","x0, #-1",1,0).words[0], 0x92800000);
        assert_eq!(q("mov","w0, #0xff00ff00",1,0).nwords, 1); assert_eq!(q("mov","w0, #0xff00ff00",1,0).words[0], 0x32089FE0);
        assert_eq!(q("mov","x0, #0xffffffff0000ffff",1,0).nwords, 1); assert_eq!(q("mov","x0, #0xffffffff0000ffff",1,0).words[0], 0x92BFFFE0);
        assert_eq!(q("add","x0, x1, #-5",1,0).words[0], 0xD1001420);
        assert_eq!(q("sub","x0, x1, #-5",1,0).words[0], 0x91001420);
        assert_eq!(q("cmp","x0, #-5",1,0).words[0], 0xB100141F);
        assert_eq!(q("add","x0, x1, #1, lsl #12",1,0).words[0], 0x91400420);
        assert_eq!(q("add","x0, x1, #-1, lsl #12",1,0).words[0], 0xD1400420);
        assert_eq!(q("add","x0, x1, #4096",1,0).words[0], 0x91400420);
        assert_eq!(q("mov","sp, #5",1,0).rc, -1);
        assert_eq!(q("mov","w0, #0x100000001",1,0).rc, -1);
        assert_eq!(q("add","x0, x1, #5, lsl #24",1,0).rc, -1);
        assert_eq!(q("add","x0, x1, #5, asr #12",1,0).rc, -1);
        assert_eq!(q("add","x0, x1, #5, x2",1,0).rc, -1);
    }
    #[test]
    fn sym_mod_phase62() {
        // A+B 表达式 + :lo12:/:abs_g*_nc: 修饰符同 C/clang;
        // adr sp/w/多余操作数此前误放行
        assert_eq!(q("adr","x0, 256+4",1,0).words[0], 0x10000820);
        assert_eq!(q("adrp","x0, 0x1234+0x1000",1,0).words[0], 0xD0000000);
        assert_eq!(q("add","x0, x0, :lo12:0x1234",1,0).words[0], 0x9108D000);
        assert_eq!(q("movk","x0, #:abs_g1_nc:0x12345678",1,0).words[0], 0xF2A24680);
        assert_eq!(q("movz","x0, #:abs_g3:0x123456789abcdef0",1,0).words[0], 0xD2E24680);
        assert_eq!(q("ldr","x0, [x1, #:lo12:0x1230]",1,0).words[0], 0xF9411820);
        assert_eq!(q("prfm","pldl1keep, [x0, #:lo12:0x1230]",1,0).words[0], 0xF9811800);
        assert_eq!(q("adr","w0, 0x100",1,0).rc, -1);
        assert_eq!(q("adr","sp, 0x100",1,0).rc, -1);
        assert_eq!(q("adr","x0, 0x100, x1",1,0).rc, -1);
        assert_eq!(q("sub","x0, x1, :lo12:0x1234",1,0).rc, -1);
        assert_eq!(q("movz","x0, #:abs_g1_nc:0x1234, lsl #16",1,0).rc, -1);
        assert_eq!(q("movz","w0, #:abs_g2_nc:0x1234",1,0).rc, -1);
        // pass1 未知符号兜底 0 (同 C), 错位修饰符 pass2 拒
        assert_eq!(q("adr","x0, :lo12:0x1234",2,0).rc, -1);
    }
    #[test]
    fn expr_phase63() {
        // 完整表达式: 括号/一元/乘除移位/位运算, 优先级同
        // clang MC (1<<2+1=5, 2|1+2=5); 符号只许 +- 常量
        assert_eq!(q("add","x0, x0, #(2+3)*4",1,0).words[0], 0x91005000);
        assert_eq!(q("add","x0, x0, #1<<2+1",1,0).words[0], 0x91001400);
        assert_eq!(q("add","x0, x0, #2|1+2",1,0).words[0], 0x91001400);
        assert_eq!(q("adr","x0, (0x100+4)",1,0).words[0], 0x10000820);
        assert_eq!(q("movz","x0, #(1<<8)|3",1,0).words[0], 0xD2802060);
        assert_eq!(q("add","x0, x0, :lo12:(0x1234+8)",1,0).words[0], 0x9108F000);
        assert_eq!(q("add","x0, x0, #1/0",2,0).rc, -1);
        assert_eq!(q("add","x0, x0, #(4",2,0).rc, -1);
        assert_eq!(q("adr","x0, foo*2",2,0).rc, -1);
        assert_eq!(q("adr","x0, -foo",2,0).rc, -1);
    }
    #[test]
    fn expr_phase64() {
        // 比较/逻辑表达式: 比较真=-1 假=0 (有符号, 同级左
        // 结合, <> 为 !=), &&/|| 真=1 无短路; 符号系数拒
        assert_eq!(q("add","x0, x0, #-(1<2)",1,0).words[0], 0x91000400);
        assert_eq!(q("add","x0, x0, #(2>3)+7",1,0).words[0], 0x91001C00);
        assert_eq!(q("movz","x0, #(1==1)&&1",1,0).words[0], 0xD2800020);
        assert_eq!(q("add","x0, x0, #(1<>2)+1",1,0).words[0], 0x91000000);
        assert_eq!(q("add","x0, x0, #(0||5)",1,0).words[0], 0x91000400);
        assert_eq!(q("add","x0, x0, #-(3>=3)",1,0).words[0], 0x91000400);
        assert_eq!(q("add","x0, x0, #foo==foo",1,0).rc, -1);
        assert_eq!(q("add","x0, x0, #foo&&1",1,0).rc, -1);
        assert_eq!(q("add","x0, x0, #1=1",2,0).rc, -1);
        assert_eq!(q("add","x0, x0, #0&&1/0",2,0).rc, -1);
        assert_eq!(q("add","x0, x0, #1< <2",2,0).rc, -1);
    }
    #[test]
    fn expr_phase65() {
        // 数字本地标签引用: 无合成符号注入时 pass1 占位 0
        // (同未知命名标签), pass2 未定义拒; 大写/尾随拒;
        // 系数 1 同命名标签 (-(1f) 拒)。注入后查表见
        // parse.rs atom 与 C 侧 sym_table。
        assert_eq!(q("b","1f",1,0).words[0], 0x14000000);
        assert_eq!(q("b","1 b",1,0).words[0], 0x14000000);
        assert_eq!(q("add","x0, x0, #1f-1b",1,0).words[0], 0x91000000);
        assert_eq!(q("b","1f",2,0).rc, -1);
        assert_eq!(q("b","1b",2,0).rc, -1);
        assert_eq!(q("b","1F",2,0).rc, -1);
        assert_eq!(q("b","1fb",2,0).rc, -1);
        assert_eq!(q("add","x0, x0, #-(1f)",1,0).rc, -1);
    }
    #[test]
    fn sys_surface_phase58() {
        // phase38/41/42/47/48/74/75 系统面此前只落 C:
        // ssbb/clrex 编码错位, sysreg/dc-ic/barrier 表旧
        assert_eq!(q("ssbb","",1,0).words[0], 0xD503309F);
        assert_eq!(q("pssbb","",1,0).words[0], 0xD503349F);
        assert_eq!(q("sb","",1,0).words[0], 0xD50330FF);
        assert_eq!(q("clrex","",1,0).words[0], 0xD5033F5F);
        assert_eq!(q("clrex","#5",1,0).words[0], 0xD503355F);
        assert_eq!(q("dfb","",1,0).words[0], 0xD5033C9F);
        assert_eq!(q("dsb","synxs",1,0).words[0], 0xD5033E3F);
        assert_eq!(q("dsb","#28",1,0).words[0], 0xD5033E3F);
        assert_eq!(q("isb","#0",1,0).words[0], 0xD50330DF);
        assert_eq!(q("msr","ssbs, #1",1,0).words[0], 0xD503413F);
        assert_eq!(q("mrs","x0, clidr_el1",1,0).words[0], 0xD5390020);
        assert_eq!(q("msr","csselr_el1, x1",1,0).words[0], 0xD51A0001);
        assert_eq!(q("mrs","x0, id_aa64mmfr2_el1",1,0).words[0], 0xD5380740);
        assert_eq!(q("dc","igvac, x0",1,0).words[0], 0xD5087660);
        assert_eq!(q("bti","jc",1,0).words[0], 0xD50324DF);
        assert_eq!(q("wfet","x0",1,0).words[0], 0xD5031000);
        assert_eq!(q("cfp","rctx, x0",1,0).words[0], 0xD50B7380);
        assert_eq!(q("dc","ivau, x0",1,0).rc, -1);
        assert_eq!(q("ic","zva, x0",1,0).rc, -1);
        assert_eq!(q("mrs","sp, nzcv",1,0).rc, -1);
        assert_eq!(q("mrs","w0, nzcv",1,0).rc, -1);
        assert_eq!(q("nop","x0",1,0).rc, -1);
        assert_eq!(q("dc","zva, x0, x1",1,0).rc, -1);
        assert_eq!(q("isb","ish",1,0).words[0], 0xD5033BDF);
    }
    #[test]
    fn sys_named_phase59() {
        // phase41/42 SYS/SYSL/AT/TLBI/PLBI/GIC 命名形此前
        // 只落 C, Rust/Python 整面 Miss (业务链误拒)
        assert_eq!(q("sys","#0, c7, c6, #1, x0",1,0).words[0], 0xD5087620);
        assert_eq!(q("sys","#3, c7, c14, #1",1,0).words[0], 0xD50B7E3F);
        assert_eq!(q("sysl","x0, #3, c7, c14, #1",1,0).words[0], 0xD52B7E20);
        assert_eq!(q("at","s1e1r, x0",1,0).words[0], 0xD5087800);
        assert_eq!(q("at","s1e3a, xzr",1,0).words[0], 0xD50E795F);
        assert_eq!(q("tlbi","vmalle1is",1,0).words[0], 0xD508831F);
        assert_eq!(q("tlbi","vae1osnxs, xzr",1,0).words[0], 0xD508913F);
        assert_eq!(q("tlbi","vmallws2e1is",1,0).words[0], 0xD50C825F);
        assert_eq!(q("plbi","vmalle1os",1,0).words[0], 0xD508A11F);
        assert_eq!(q("plbi","perme1os, x0",1,0).words[0], 0xD508A120);
        assert_eq!(q("gic","cddis, x0",1,0).words[0], 0xD508C100);
        assert_eq!(q("gicr","x0, cdia",1,0).words[0], 0xD528C300);
        assert_eq!(q("trcit","x0",1,0).words[0], 0xD50B72E0);
        assert_eq!(q("gcspushm","x0",1,0).words[0], 0xD50B7700);
        assert_eq!(q("apas","x0",1,0).words[0], 0xD50E7000);
        assert_eq!(q("gcspopm","x0",1,0).words[0], 0xD52B7720);
        assert_eq!(q("sys","#8, c7, c6, #1, x0",1,0).rc, -1);
        assert_eq!(q("sys","#0, c16, c6, #1, x0",1,0).rc, -1);
        assert_eq!(q("sys","#0, c7, c6, #1, sp",1,0).rc, -1);
        assert_eq!(q("at","vae1, x0",1,0).rc, -1);
        assert_eq!(q("tlbi","s1e1r, x0",1,0).rc, -1);
        assert_eq!(q("at","s1e1r, x0, x1",1,0).rc, -1);
        assert_eq!(q("tlbi","vae1, x0, x1",1,0).rc, -1);
        assert_eq!(q("tlbi","vmalle1is, x0",1,0).rc, -1);
        assert_eq!(q("gicr","cdia, x0",1,0).rc, -1);
        assert_eq!(q("apas","sp",1,0).rc, -1);
    }
    #[test]
    fn pac_reg_phase60() {
        // PAC/AUT/XPAC 寄存器形/PACGA/AUTIASPPCR/label 形/
        // BRAA 家族此前只落 C, Rust/Python 整面 Miss
        assert_eq!(q("pacia","x0, x1",1,0).words[0], 0xDAC10020);
        assert_eq!(q("pacia","x0, sp",1,0).words[0], 0xDAC103E0);
        assert_eq!(q("autdb","xzr, x2",1,0).words[0], 0xDAC11C5F);
        assert_eq!(q("paciza","x0",1,0).words[0], 0xDAC123E0);
        assert_eq!(q("xpaci","xzr",1,0).words[0], 0xDAC143FF);
        assert_eq!(q("pacga","x0, x1, x2",1,0).words[0], 0x9AC23020);
        assert_eq!(q("pacga","x0, x1, sp",1,0).words[0], 0x9ADF3020);
        assert_eq!(q("autiasppcr","x0",1,0).words[0], 0xDAC1901E);
        assert_eq!(q("autibsppcr","xzr",1,0).words[0], 0xDAC197FE);
        assert_eq!(q("autiasppc","-16",1,0).words[0], 0xF380009F);
        assert_eq!(q("retaasppc","-262140",1,0).words[0], 0x551FFFFF);
        assert_eq!(q("braa","x0, x1",1,0).words[0], 0xD71F0801);
        assert_eq!(q("blraa","x0, sp",1,0).words[0], 0xD73F081F);
        assert_eq!(q("braaz","xzr",1,0).words[0], 0xD61F0BFF);
        assert_eq!(q("pacia","x0, x1, x2",1,0).rc, -1);
        assert_eq!(q("pacia","sp, x1",1,0).rc, -1);
        assert_eq!(q("pacia","x0, xzr",1,0).rc, -1);
        assert_eq!(q("pacia","w0, x1",1,0).rc, -1);
        assert_eq!(q("paciza","x0, x1",1,0).rc, -1);
        assert_eq!(q("pacga","x0, x1, xzr",1,0).rc, -1);
        assert_eq!(q("pacga","x0, sp, x2",1,0).rc, -1);
        assert_eq!(q("autiasppcr","sp",1,0).rc, -1);
        assert_eq!(q("autiasppc","-16, x0",1,0).rc, -1);
        assert_eq!(q("autiasppc","16",1,0).rc, -1);
        assert_eq!(q("braa","x0, xzr",1,0).rc, -1);
        assert_eq!(q("braaz","sp",1,0).rc, -1);
    }
    #[test]
    fn err_text() {
        let o = q("b","x0",2,0);
        assert_eq!(o.rc, -1);
    }
}
