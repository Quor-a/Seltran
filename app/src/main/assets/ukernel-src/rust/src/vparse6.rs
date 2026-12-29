//! 阶段 2 第十六步: SIMD/FP 前置组第六片 (ldst_lane / ldst_multi) 走 Rust。
//!
//! 把 `asm_ldst_lane` (ld1..ld4/st1..st4 单结构 lane, 复用 enc2 kind 25)
//! 与 `asm_ldst_multi` (多结构/交织, 复用 enc2 kind 23) 两组的解析与决策
//! 搬进 Rust; C 包装 `asm_vprefix6_wrap` 只剩 `emit32`。
//!
//! 复刻要点: `snprintf(work,2048)` / `list[256]` / `lane[32]` / `base[32]`
//! 的按字节截断、`strtok(list,",")`、`sf_parse_reg`、`parse_num`
//! (`strtoull(...,0)`)、`parse_reg`、`skipws`、`ldm_arrange` 表、
//! `opc[]` 7 项表, 以及 lane 的 Q/S/size 反推与后索引立即数校验。
//!
//! 三份无共享实现:
//!   - C:      `asm_ldst_lane_c` / `asm_ldst_multi_c` 真实发射
//!   - Rust:   `uk_rs_asm_vprefix6`
//!   - Python: `tools/rust_vprefix6_diff.py` 从 C 源独立解析表 + 决策/编码模型

use std::ffi::{c_char, c_int, CStr};
use std::panic::catch_unwind;

use crate::instr::UkRsInstrOut;
use crate::enc2::encode2;
use crate::parse::{parse_num, parse_reg, skipws, trim};
use crate::vparse::{bad, hit, sf_parse_reg};

fn cbytes(s: &[u8], n: usize) -> Vec<u8> {
    let mut v = s.to_vec();
    v.truncate(n);
    v
}
fn enc_word(kind: u32, a: &[u64]) -> Result<Vec<u32>, String> {
    encode2(kind, a).map(|w| vec![w])
}
fn ldst_mn(mn: &str) -> Option<(u32, u32)> {
    let b = mn.as_bytes();
    if b.len() != 3 { return None; }
    if !((b[0] == b'l' && b[1] == b'd') || (b[0] == b's' && b[1] == b't')) { return None; }
    if b[2] < b'1' || b[2] > b'4' { return None; }
    Some((if b[0] == b'l' { 1 } else { 0 }, (b[2] - b'0') as u32))
}
/// C 的 strtok(list, ",") 逐个取, 最多 4 个, 返回 (items, overflow)。
fn tok_list(list: &[u8], max: usize) -> (Vec<Vec<u8>>, bool) {
    let mut out = Vec::new(); let mut i = 0usize;
    while i < list.len() && out.len() < max {
        while i < list.len() && list[i] == b',' { i += 1; }
        if i >= list.len() { break; }
        let st = i;
        while i < list.len() && list[i] != b',' { i += 1; }
        out.push(trim(&list[st..i]).to_vec());
    }
    // 是否还有剩余 token
    let mut j = i;
    while j < list.len() && list[j] == b',' { j += 1; }
    (out, j < list.len())
}
/// phase31: 寄存器列表展开 (列表形与范围形 {v0.16b-v1.16b} 双形,
/// 与 C parse_vreg_list 同口径: 范围至少两个、排列一致、总数 <=4)。
/// 返回 (regs, arr, nreg, overflow); 任一 token 非法返回 Err(与 C 同文案)。
fn vreg_list(mn: &str, items: &[Vec<u8>]) -> Result<([u32;4], [String;4], usize, bool), String> {
    let mut regs = [0u32;4];
    let mut arr = [String::new(),String::new(),String::new(),String::new()];
    let mut nreg = 0usize; let mut overflow = false;
    for it in items {
        if let Some(dash) = it.iter().position(|&c| c == b'-') {
            let (a, b) = (&it[..dash], &it[dash+1..]);
            let bad_range = || format!("{}: bad vector register range '{}'", mn,
                                       String::from_utf8_lossy(&trim(a)));
            let za = sf_reg_b(&trim(a)).ok_or_else(bad_range)?;
            let zb = sf_reg_b(&trim(b)).ok_or_else(bad_range)?;
            if trim(a).first() != Some(&b'v') || trim(b).first() != Some(&b'v')
                || za.2 >= 0 || zb.2 >= 0 || za.1 != zb.1 { return Err(bad_range()); }
            let cnt = ((zb.0.wrapping_sub(za.0)) & 31) + 1;
            if cnt < 2 { return Err(format!("{}: 范围形至少两个向量寄存器", mn)); }
            for k in 0..cnt {
                if nreg >= 4 { overflow = true; }
                else { regs[nreg] = (za.0 + k) & 31; arr[nreg] = za.1.clone(); nreg += 1; }
            }
        } else {
            let z = sf_reg_b(it).ok_or_else(|| format!(
                "{}: bad vector register '{}'", mn, String::from_utf8_lossy(it)))?;
            if it.first() != Some(&b'v') || z.2 >= 0 {
                return Err(format!("{}: bad vector register '{}'", mn,
                                   String::from_utf8_lossy(it)));
            }
            if nreg >= 4 { overflow = true; }
            else { regs[nreg] = z.0; arr[nreg] = z.1; nreg += 1; }
        }
    }
    Ok((regs, arr, nreg, overflow))
}
fn sf_reg_b(b: &[u8]) -> Option<(u32, String, i32)> {
    sf_parse_reg(&String::from_utf8_lossy(b))
}
fn parse_reg_b(b: &[u8]) -> Option<(u32, i32, i32)> { parse_reg(b) }
fn opc_table() -> &'static [(u32, u32, u32)] { &[
    (1,1,0x7),(2,1,0xA),(3,1,0x6),(4,1,0x2),
    (1,2,0x8),(1,3,0x4),(1,4,0x0),
] }
pub(crate) fn ldm_table() -> &'static [(&'static str, u32, u32)] { &[
    ("8b",0,0),("16b",1,0),("4h",0,1),("8h",1,1),
    ("2s",0,2),("4s",1,2),("1d",0,3),("2d",1,3),
] }

/// 基址 `[xN|sp]` 与后索引解析 (lane / multi 共用的尾部形状)。
/// 返回 (Rn, Rm, post, err)。
fn tail(p0: &[u8], mn: &str, want_imm: u64, bad_num: &str, bad_val: &str)
    -> Result<(u32,u32,u32), String> {
    let mut p = skipws(p0);
    if p.first() == Some(&b',') { p = skipws(&p[1..]); }
    if p.first() != Some(&b'[') { return Err(format!("{}: 需要 [基址]", mn)); }
    let cl = p.iter().position(|&c| c == b']')
        .ok_or_else(|| format!("{}: 基址缺少 ']'", mn))?;
    let base = cbytes(&p[1..cl], 31);
    let rn = parse_reg_b(&trim(&base))
        .ok_or_else(|| format!("{}: bad base '{}'", mn, String::from_utf8_lossy(&trim(&base))))?.0;
    p = skipws(&p[cl+1..]);
    let mut rm = 0u32; let mut post = 0u32;
    if p.first() == Some(&b',') {
        let imm = trim(&p[1..]).to_vec();
        post = 1;
        if imm.first() == Some(&b'#') {
            let v = match parse_num(&imm[1..]) {
                Some(x) => x,
                None => return Err(bad_num.to_string()),
            };
            if v != want_imm { return Err(bad_val.to_string()); }
            rm = 31;
        } else {
            let z = parse_reg_b(&imm);
            match z {
                Some((r, _, i64v)) if r != 31 && i64v != 0 => rm = r,
                _ => return Err(format!("{}: 后索引寄存器应为 x0..x30", mn)),
            }
        }
    }
    Ok((rn, rm, post))
}

/// 第六片 2 组决策: rc=1 表示交回 C 前置链。
pub(crate) fn decide6(mn: &str, rest: &str) -> (i32, Vec<u32>, String) {
    let (l, selem) = match ldst_mn(mn) { Some(x) => x, None => return (1, vec![], String::new()) };
    let work = cbytes(rest.as_bytes(), 2047);
    let lb = work.iter().position(|&c| c == b'{');
    let rb = work.iter().position(|&c| c == b'}');

    /* ---- asm_ldst_lane (业务链在 ldst_multi 之前) ---- */
    if let (Some(lbi), Some(rbi)) = (lb, rb) {
        if rbi >= lbi {
            let after = skipws(&work[rbi+1..]);
            if after.first() == Some(&b'[') && after.get(1).map_or(false, |c| c.is_ascii_digit()) {
                let le = after[1..].iter().position(|&c| c == b']');
                let le = match le {
                    Some(x) => x + 1,
                    None => return bad(format!("{}: lane 索引缺少 ']'", mn)),
                };
                let lane = cbytes(&after[1..le], 31);
                let index = match parse_num(&lane) {
                    Some(x) => x,
                    None => return bad(format!("{}: bad lane index '{}'", mn, String::from_utf8_lossy(&lane))),
                };
                let list = cbytes(&work[lbi+1..rbi], 255);
                let (items, tok_overflow) = tok_list(&list, 4);
                let (regs, arr, nreg, overflow) = match vreg_list(mn, &items) {
                    Ok(x) => x,
                    Err(e) => return bad(e),
                };
                if overflow || tok_overflow { return bad(format!("{}: 寄存器列表过长", mn)); }
                if nreg != selem as usize {
                    return bad(format!("{}: 需要恰好 {} 个向量寄存器", mn, selem));
                }
                let mut width = 0xFFu32;
                for k in 0..selem as usize {
                    let w2 = match arr[k].as_str() {
                        "b" => 0, "h" => 1, "s" => 2, "d" => 3,
                        _ => return bad(format!("{}: lane 排列应为 b/h/s/d (得到 '{}')", mn, arr[k])),
                    };
                    if k == 0 { width = w2; }
                    else if w2 != width { return bad(format!("{}: lane 排列必须一致", mn)); }
                    if regs[k] != ((regs[0] + k as u32) & 31) {
                        return bad(format!("{}: 寄存器列表必须连续", mn));
                    }
                }
                let maxidx = 15u32 >> width;
                if index as u64 > maxidx as u64 {
                    return bad(format!("{}: lane 索引越界 (0..{})", mn, maxidx));
                }
                let ix = index as u32;
                let (q, ss, size) = match width {
                    0 => ((ix >> 3) & 1, (ix >> 2) & 1, ix & 3),
                    1 => ((ix >> 2) & 1, (ix >> 1) & 1, (ix & 1) << 1),
                    2 => ((ix >> 1) & 1, ix & 1, 0),
                    _ => (ix & 1, 0, 1),
                };
                let mut opcode = (if width == 3 { 2u32 } else { width }) << 1;
                let rr = (selem - 1) & 1;
                opcode |= (selem - 1) >> 1;
                let ebytes = 1u32 << width;
                let rt = regs[0];
                // p = skipws(le+1) 对应 after[le+1..] (after 起点是 rb+1 skipws 后)
                let p0 = skipws(&after[le+1..]);
                let exp = format!("{}: 立即数后索引应为 #{} (selem*ebytes)", mn, selem * ebytes);
                let (rn, rm, post) = match tail(p0, mn, (selem * ebytes) as u64, &exp, &exp) {
                    Ok(x) => x,
                    Err(e) => return bad(e),
                };
                return hit(enc_word(25, &[q as u64, post as u64, l as u64, rr as u64,
                                         rm as u64, opcode as u64, ss as u64, size as u64,
                                         rn as u64, rt as u64]));
            }
        }
    }

    /* ---- asm_ldst_multi ---- */
    if lb.is_none() { return (1, vec![], String::new()); }
    let lbi = lb.unwrap();
    let rbi = match rb { Some(x) if x >= lbi => x,
                         _ => return bad(format!("{}: 寄存器列表缺少 '}}'", mn)) };
    let list = cbytes(&work[lbi+1..rbi], 255);
    let (items, tok_overflow) = tok_list(&list, 4);
    let (regs, arr, nreg, overflow) = match vreg_list(mn, &items) {
        Ok(x) => x,
        Err(e) => return bad(e),
    };
    if nreg == 0 || overflow || tok_overflow { return bad(format!("{}: 只支持 1~4 个向量寄存器", mn)); }
    let (q, size) = match ldm_table().iter().find(|x| x.0 == arr[0]) {
        Some(x) => (x.1, x.2),
        None => return bad(format!("{}: 不支持的排列 '{}'", mn, arr[0])),
    };
    for k in 1..nreg {
        if arr[k] != arr[0] || regs[k] != ((regs[0] + k as u32) & 31) {
            return bad(format!("{}: 寄存器列表必须连续且排列一致", mn));
        }
    }
    let rt = regs[0];
    if selem > 1 && nreg != selem as usize {
        return bad(format!("{}: 交织结构需要恰好 {} 个连续向量寄存器", mn, selem));
    }
    let rpt = if selem > 1 { 1u32 } else { nreg as u32 };
    let opcode = match opc_table().iter().find(|x| x.0 == rpt && x.1 == selem) {
        Some(x) => x.2,
        None => return bad(format!("{}: 不支持的寄存器数组合", mn)),
    };
    if size == 3 && q == 0 && selem != 1 {
        return bad(format!("{}: 1D 排列不允许交织结构", mn));
    }
    let p0 = skipws(&work[rbi+1..]);
    let datasize = 64u32 << q;
    let expimm = rpt * selem * (datasize / 8);
    let bad_num = format!("{}: bad post-index immediate", mn);
    let bad_val = format!("{}: 立即数后索引应为 #{} (官方 Q 编码)", mn, expimm);
    let (rn, rm, post) = match tail(p0, mn, expimm as u64, &bad_num, &bad_val) {
        Ok(x) => x,
        Err(e) => return bad(e),
    };
    hit(enc_word(23, &[q as u64, l as u64, rm as u64, opcode as u64,
                       size as u64, rn as u64, rt as u64, post as u64]))
}

/// C ABI: SIMD/FP 前置组第六片决策。
/// # Safety
/// mn/rest 为 NUL 结尾 C 字符串; out 指向单个 UkRsInstrOut。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_asm_vprefix6(
    mn: *const c_char, rest: *const c_char, out: *mut UkRsInstrOut,
) -> c_int {
    catch_unwind(|| {
        if mn.is_null() || rest.is_null() || out.is_null() { return -99; }
        let m = match CStr::from_ptr(mn).to_str() { Ok(x) => x, Err(_) => return -99 };
        let r = match CStr::from_ptr(rest).to_str() { Ok(x) => x, Err(_) => return -99 };
        let (rc, ws, e) = decide6(m, r);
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
    fn tables() { assert_eq!(opc_table().len(), 7); assert_eq!(ldm_table().len(), 8); }
    #[test]
    fn lane_ok() { assert_eq!(decide6("ld1","{v0.b}[0], [x1]").0, 0); }
    #[test]
    fn multi_ok() { assert_eq!(decide6("ld1","{v0.8b}, [x1]").0, 0); }
    #[test]
    fn miss() { assert_eq!(decide6("add","x0, x1, x2").0, 1); }
}
