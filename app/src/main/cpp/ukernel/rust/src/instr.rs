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
use crate::parse::{parse_reg, parse_shift, parse_extend, cond_code, parse_expr, rel_off, Sym};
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

/// 第一片决策: 返回 Miss 表示交给 C 尾部分派。
fn decide(c: &Ctx) -> Dec {
    let mn = c.mn;
    let hit = |r: Result<Vec<u32>, String>| Dec::Hit(r);
    let one = |k: u32, a: &[u64]| -> Result<Vec<u32>, String> { enc_word(k, a).map(|w| vec![w]) };

    /* --- 伪指令与系统指令 --- */
    /* 第二阶段: hint 家族真实编码 (此前 yield/wfe/sev 全发 NOP) */
    if let Some(w) = match mn {
        "nop" => Some(0xD503201Fu32), "yield" => Some(0xD503203F),
        "wfe" => Some(0xD503205F), "wfi" => Some(0xD503207F),
        "sev" => Some(0xD503209F), "sevl" => Some(0xD50320BF),
        "esb" => Some(0xD503221F), "csdb" => Some(0xD503229F),
        "clrex" => Some(0xD503305F), "ssbb" => Some(0xD50330FF),
        "pssbb" => Some(0xD50334FF), _ => None,
    } { return hit(Ok(vec![w])); }
    if mn == "hint" {
        return hit((|| {
            c.need(1)?;
            let imm = parse_expr(c.t(0), &c.syms, c.pass)
                .filter(|v| *v <= 127)
                .ok_or_else(|| "hint: bad imm".to_string())?;
            Ok(vec![0xD503201Fu32 | ((imm as u32) << 5)])
        })());
    }
    if matches!(mn, "dmb" | "dsb" | "isb") {
        return hit((|| {
            let opts: [(&str, u32); 12] = [("sy",15),("st",14),("ld",13),("ish",11),
                ("ishst",10),("ishld",9),("nsh",7),("nshst",6),("nshld",5),
                ("osh",3),("oshst",2),("oshld",1)];
            let mut crm = 15u32; let mut found = c.n() == 0;
            if c.n() >= 1 {
                for (nm, v) in opts { if c.t(0) == nm { crm = v; found = true; } }
            }
            if !found { return Err(format!("{}: bad barrier option", mn)); }
            if mn == "isb" {
                if crm != 15 { return Err("isb: only sy".to_string()); }
                return Ok(vec![0xD5033FDF]);
            }
            Ok(vec![(if mn == "dsb" { 0xD503309Fu32 } else { 0xD50330BF }) | (crm << 8)])
        })());
    }
    if mn == "mrs" || mn == "msr" {
        return hit((|| {
            let sr: [(&str, u32, u32); 9] = [
                ("nzcv",0xD53B4200,0xD51B4200),("daif",0xD53B4220,0xD51B4220),
                ("fpcr",0xD53B4400,0xD51B4400),("fpsr",0xD53B4420,0xD51B4420),
                ("currentel",0xD5384240,0),("ctr_el0",0xD53B0020,0),
                ("dczid_el0",0xD53B00E0,0),("cntfrq_el0",0xD53BE000,0),
                ("cntvct_el0",0xD53BE040,0)];
            let is_mrs = mn == "mrs";
            c.need(2)?;
            let nm = if is_mrs { c.t(1) } else { c.t(0) };
            for (n2, rd, wr) in sr {
                if nm != n2 { continue; }
                if !is_mrs && wr == 0 {
                    return Err(format!("msr: {} read-only here", nm));
                }
                let (r1, _, _) = c.reg(if is_mrs { 0 } else { 1 })?;
                return Ok(vec![(if is_mrs { rd } else { wr }) | r1]);
            }
            Err(format!("{}: unsupported sysreg '{}'", mn, nm))
        })());
    }
    if mn == "dc" || mn == "ic" {
        return hit((|| {
            let ops: [(&str, u32); 9] = [
                ("zva",0xD50B7420),("cvau",0xD50B7B20),("cvac",0xD50B7A20),
                ("civac",0xD50B7E20),("cvap",0xD50B7C20),("cvadp",0xD50B7D20),
                ("ivau",0xD50B7520),("iallu",0xD508751F),("ialluis",0xD508711F)];
            c.need(1)?;
            for (nm, w) in ops {
                if c.t(0) != nm { continue; }
                if w & 31 == 31 { return Ok(vec![w]); }
                c.need(2)?; let (r1, _, _) = c.reg(1)?;
                return Ok(vec![w | r1]);
            }
            Err(format!("{}: unsupported op '{}'", mn, c.t(0)))
        })());
    }
    if mn == "prfm" || mn == "prfum" {
        return hit((|| {
            let prf: [(&str, u32); 18] = [
                ("pldl1keep",0),("pldl1strm",1),("pldl2keep",2),("pldl2strm",3),
                ("pldl3keep",4),("pldl3strm",5),("plil1keep",8),("plil1strm",9),
                ("plil2keep",10),("plil2strm",11),("plil3keep",12),("plil3strm",13),
                ("pstl1keep",16),("pstl1strm",17),("pstl2keep",18),("pstl2strm",19),
                ("pstl3keep",20),("pstl3strm",21)];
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
            let (rn, _, _) = c.reg(1)?;
            let mut o: i64 = 0;
            if c.n() >= 3 {
                o = parse_expr(c.t(2), &c.syms, c.pass)
                    .map(|v| v as i64)
                    .ok_or_else(|| "prfm: bad offset".to_string())?;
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
    if matches!(mn, "svc" | "hlt" | "brk") {
        return hit((|| {
            let base: u32 = if mn == "svc" { 0xD4000001 }
                           else if mn == "brk" { 0xD4200000 } else { 0xD4400000 };
            c.need(1)?; let imm = c.imm(0)?;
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
            c.need(2)?; let (rd,_,_) = c.reg(0)?;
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
            c.need(2)?; let (rd,_,_) = c.reg(0)?; let imm = c.imm(1)?;
            if c.n() >= 3 {
                if let Some((t,a)) = parse_shift(c.t(2).as_bytes()) { if t == 0 { hw = (a/16) as u64; } }
            }
            one(1, &[opc, rd as u64, imm, hw])
        })());
    }
    if mn == "mov" {
        return hit((|| {
            c.need(2)?; let (rd,sp1,i64_1) = c.reg(0)?;
            if c.t(1).as_bytes().first() == Some(&b'#') {
                let imm = c.imm(1)?;
                if imm == 0 { return one(1, &[2, rd as u64, 0, 0]); }
                let halves = if i64_1 != 0 { 4 } else { 2 };
                let mut nz = 0;
                for h in 0..halves { if (imm >> (16*h)) & 0xFFFF != 0 { nz += 1; } }
                if nz > 2 {
                    if encode_bitmask(imm, i64_1 != 0).is_some() {
                        return one(2, &[1, rd as u64, 31, imm]);
                    }
                }
                let mut ws = Vec::new(); let mut first = true;
                for h in 0..halves {
                    let part = (imm >> (16*h)) & 0xFFFF;
                    if part == 0 && !first { continue; }
                    ws.push(enc_word(1, &[if first {2} else {3}, rd as u64, part, h])?);
                    first = false;
                }
                return Ok(ws);
            }
            let (r2,sp2,_) = parse_reg(c.t(1).as_bytes()).ok_or("mov: bad operand")?;
            if sp1 != 0 || sp2 != 0 {
                return one(0, &[0, 0, rd as u64, r2 as u64, 0, 0]);
            }
            one(10, &[1, 0, 0, 0, r2 as u64, 31, rd as u64])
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
            let (rd, i_rn) = if is_cmp {
                let (rn,_,_) = c.reg(0)?;
                (31u32, rn)
            } else {
                c.need(3)?; let (rd,_,_) = c.reg(0)?; let (rn,_,_) = c.reg(1)?;
                (rd, rn)
            };
            let oi = if is_cmp { 1 } else { 2 };
            if c.t(oi).as_bytes().first() == Some(&b'#') {
                let mut shift = 0u64;
                let imm = c.imm(oi)?;
                if c.n() > if is_cmp {2} else {3} {
                    let si = if is_cmp {2} else {3};
                    if let Some((t,a)) = parse_shift(c.t(si).as_bytes()) {
                        if t == 0 { shift = (a/12) as u64; }
                    }
                }
                return one(0, &[if is_sub {1} else {0}, s_, rd as u64, i_rn as u64, imm, shift]);
            }
            let (rm,_,_) = c.reg(oi)?;
            let mut shift = 0u64; let mut amt = 0u64;
            if c.n() > if is_cmp {2} else {3} {
                let si = if is_cmp {2} else {3};
                if let Some((t,a)) = parse_shift(c.t(si).as_bytes()) { shift = t as u64; amt = a as u64; }
                else if let Some((opt,a3)) = parse_extend(c.t(si).as_bytes()) {
                    return one(12, &[if is_sub {1} else {0}, s_, opt as u64, a3 as u64,
                                     rm as u64, i_rn as u64, rd as u64]);
                }
            }
            one(11, &[if is_sub {1} else {0}, s_, shift, amt, rm as u64,
                      i_rn as u64, rd as u64])
        })());
    }
    /* --- 逻辑运算 --- */
    { let h = mnem_lookup(0, mn);
      if h[0] == 1 {
        return hit((|| {
            let is_tst = mn == "tst";
            c.need(if is_tst {2} else {3})?;
            let (mut rd, _, _) = c.reg(0)?;
            let mut rn = rd; rd = 31;
            if !is_tst { rn = c.reg(1)?.0; rd = c.reg(0)?.0; }
            let oi = if is_tst {1} else {2};
            if c.t(oi).as_bytes().first() == Some(&b'#') {
                let imm = c.imm(oi)?;
                return one(2, &[h[2], rd as u64, rn as u64, imm]);
            }
            let rm = c.reg(oi)?.0;
            let mut shift = 0u64; let mut amt = 0u64;
            if c.n() > if is_tst {2} else {3} {
                if let Some((t,a)) = parse_shift(c.t(if is_tst {2} else {3}).as_bytes()) {
                    shift = t as u64; amt = a as u64;
                }
            }
            one(10, &[h[2], h[3], shift, amt, rm as u64, rn as u64, rd as u64])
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
            c.need(4)?; let (rd,_,_) = c.reg(0)?; let (rn,_,_) = c.reg(1)?;
            let (rm,_,_) = c.reg(2)?;
            let cc = cond_code(c.t(3).as_bytes());
            if cc < 0 { return Err(format!("bad condition '{}'", c.t(3))); }
            one(13, &[h[2], h[3], cc as u64, rm as u64, rn as u64, rd as u64])
        })());
      }
      if mn == "cset" || mn == "csetm" {
        return hit((|| {
            c.need(2)?; let (rd,_,_) = c.reg(0)?;
            let cc = cond_code(c.t(1).as_bytes());
            if cc < 0 { return Err("bad condition".into()); }
            let is_m = mn == "csetm";
            one(13, &[if is_m {1} else {0}, if is_m {0} else {1},
                      (cc ^ 1) as u64, 31, 31, rd as u64])
        })());
      }
    }
    /* --- ARMv8.1 LSE 原子内存操作 --- */
    { let h = mnem_lookup(2, mn);
      if h[0] == 1 {
        return hit((|| {
            let (acq, rel, mut sz, st) = (h[5], h[6], h[7], h[3]);
            if st != 0 && acq != 0 {
                return Err(format!("{}: ST* 别名要求 A=0 (Rt=XZR)", mn));
            }
            let (rs, rt, rn, i64_1) = if st != 0 {
                c.need(2)?; let q = c.reg(0)?;
                (q.0, 31u32, c.reg(1)?.0, q.2)
            } else {
                c.need(3)?; let q = c.reg(0)?;
                (q.0, c.reg(1)?.0, c.reg(2)?.0, q.2)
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
            let (rs, rt, rn, i64_1, i64_2) = if h[2] != 0 {
                c.need(2)?; let q = c.reg(0)?;
                (31u32, q.0, c.reg(1)?.0, q.2, 0i32)
            } else {
                c.need(3)?; let rs = c.reg(0)?.0; let q = c.reg(1)?;
                (rs, q.0, c.reg(2)?.0, 0i32, q.2)
            };
            if h[8] == 0 { sz = if h[2] != 0 { if i64_1 != 0 {3} else {2} }
                               else { if i64_2 != 0 {3} else {2} }; }
            one(21, &[sz, h[2], h[3], rs as u64, rn as u64, rt as u64])
        })());
      }
    }
    /* --- Compare and swap --- */
    if mn.as_bytes().get(..3) == Some(b"cas") {
        return hit((|| {
            let (ok, acq, rel, sz0, fixed) = suffix_ok(&mn[3..], 3);
            let mut sz = sz0 as u64;
            if !ok { return Err("bad CAS suffix".into()); }
            c.need(3)?; let (rs,_,i64_1) = c.reg(0)?; let (rt,_,_) = c.reg(1)?;
            let (rn,_,_) = c.reg(2)?;
            if fixed == 0 { sz = if i64_1 != 0 {3} else {2}; }
            one(22, &[sz, acq as u64, rel as u64, rs as u64, rn as u64, rt as u64])
        })());
    }
    /* --- 加载存储 --- */
    { let h = mnem_lookup(4, mn);
      if h[0] == 1 {
        return hit((|| {
            let (size, opc) = (h[2], h[3]);
            let is_ldur = mn == "ldur"; let is_stur = mn == "stur";
            let is_tr = mn.starts_with("ldtr") || mn.starts_with("sttr");
            if c.n() == 2 && !c.rest.contains('[') {
                let (rd,_,_) = c.reg(0)?;
                let t = parse_expr(c.t(1), &c.syms, c.pass).ok_or_else(||
                    format!("{}: unknown literal label '{}'", mn, c.t(1)))?;
                let lc = if size == 3 {1} else if size == 2 {2} else {0};
                return one(18, &[lc, rd as u64, (t as i64).wrapping_sub(c.pos as i64) as u64]);
            }
            c.need(2)?; let (rd,_,_) = c.reg(0)?; let (rn,_,_) = c.reg(1)?;
            let mut sub = 4u64; let mut o = 0i64;
            if c.n() >= 3 {
                if c.t(2).as_bytes().first() == Some(&b'#') {
                    let v = parse_expr(c.t(2), &c.syms, c.pass).ok_or("bad offset")?;
                    o = v as i64;
                } else {
                    let rm = c.reg(2)?.0;
                    let mut sbit = if size != 0 {1u64} else {0u64};
                    if c.n() >= 4 {
                        if let Some((t,a)) = parse_shift(c.t(3).as_bytes()) {
                            if t == 0 { sbit = if a != 0 {1} else {0}; }
                        }
                    }
                    return one(17, &[size, opc, rd as u64, rn as u64, rm as u64, 3, sbit]);
                }
            }
            if is_tr { sub = 2; }
            else if is_ldur || is_stur { sub = 0; }
            else if c.post != 0 { sub = 1; }
            else if c.pre != 0 { sub = 3; }
            one(16, &[size, opc, rd as u64, rn as u64, o as u64, sub])
        })());
      }
    }
    if mn == "ldp" || mn == "stp" {
        return hit((|| {
            let mut mode = 2u64;
            c.need(3)?; let (rd,_,i64_1) = c.reg(0)?; let (rt2,_,_) = c.reg(1)?;
            let (rn,_,_) = c.reg(2)?;
            let mut o = 0i64;
            if c.n() >= 4 {
                let v = parse_expr(c.t(3), &c.syms, c.pass).ok_or("bad pair offset")?;
                o = v as i64;
            }
            if c.post != 0 { mode = 1; } else if c.pre != 0 { mode = 3; }
            one(19, &[if i64_1 != 0 {2} else {0}, mode, if mn=="ldp" {1} else {0},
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
        if mn.is_null() || rest.is_null() || out.is_null() || nsym > 512 { return -99; }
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
        let p = prep(rest_s.as_bytes());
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
    fn second_slice() {
        assert_eq!(q("ldr","x0, [x1]",1,0).rc, 0);
        assert_eq!(q("and","x0, x1, x2",1,0).rc, 0);
        assert_eq!(q("ldadd","x0, x1, [x2]",1,0).rc, 0);
    }
    #[test]
    fn err_text() {
        let o = q("b","x0",2,0);
        assert_eq!(o.rc, -1);
    }
}
