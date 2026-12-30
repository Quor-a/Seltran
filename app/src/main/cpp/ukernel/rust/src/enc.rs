//! 阶段 2 第一步: AArch64 汇编器的「编码内核」切片搬进 Rust。
//!
//! `src/uk_arm64_asm.c` 里 23 个 `e_*` 函数是纯位拼装 (uint32 结果 +
//! 少量范围检查/错误文本), 无 `as_t` 状态依赖。本模块把它们实现为
//! `encode(kind, args) -> Result<u32, String>`, 用 cbindgen 导出统一 FFI
//! `uk_rs_encode`; C 侧在 `UK_WITH_RUST_UKP` 下把 `e_*` 转发过来, 成功再
//! 走原来的 `emit32` (对齐/容量/小端写回逻辑仍留 C), 失败把 Rust 生成的
//! 错误文本用 `aerr(A,"%s",e)` 写回 —— 文本与 C 版逐字一致。
//!
//! `a64_encode_bitmask` (DecodeBitMask 反查) 也一并搬入, 是纯算法。
//!
//! 独立裁判: `tools/rust_enc_diff.py` 用 C 版 `e_*_c`、Rust FFI 与独立
//! Python 位拼装模型三份无共享实现逐条对拍; 另有 `--arm64-emit` 冻结表
//! 与 3694 个官方锚点验证业务路径不变。

use std::ffi::{c_char, c_int};
use std::panic::catch_unwind;

/// kind -> (名称, 参数个数), 与 C 侧包装里的 uk_rs_encode 调用一一对应。
/// args 统一为 u64: 无符号字段直接放, 有符号 off 按位模式放 (Rust 侧 as i64)。
// ---- DecodeBitMask 反查 (对齐 src/uk_arm64_int.h) ----
fn ror(x: u64, r: u32, width: u32) -> u64 {
    // 对齐 src/uk_arm64_int.h 的 a64_ror: width==64 真旋转 (len=6 位掩码)
    if width == 0 || width > 64 { return x; }
    if width == 64 { let r = r & 63; return if r == 0 { x } else { (x >> r) | (x << (64 - r)) }; }
    let r = r & (width - 1);
    if r == 0 { return x; }
    let m = (1u64 << width) - 1;
    let x = x & m;
    ((x >> r) | (x << (width - r))) & m
}

fn decode_bitmask(n: i32, immr: u32, imms: u32, is64: bool) -> Option<u64> {
    let t = ((n as u32) << 6) | ((!imms) & 0x3f);
    let mut len = 0u32;
    let mut z = t;
    while { z >>= 1; z } != 0 { len += 1; }
    if len < 1 { return None; }
    let levels = (1u32 << len) - 1;
    let s = imms & levels;
    let r = immr & levels;
    if s == levels { return None; }
    let welem = (1u64 << (s + 1)) - 1;
    let mut wmask = ror(welem, r, 1u32 << len);
    let mut i = 1u32 << len;
    while i < 64 { wmask |= wmask << i; i <<= 1; }
    if !is64 { wmask &= 0xffff_ffff; }
    Some(wmask)
}

pub(crate) fn encode_bitmask(imm: u64, is64: bool) -> Option<(i32, u32, u32)> {
    let x = if is64 { imm } else { imm & 0xffff_ffff };
    for n in 0..=1 {
        if n == 1 && !is64 { continue; }
        for imms in 0..64u32 {
            for immr in 0..64u32 {
                if let Some(w) = decode_bitmask(n, immr, imms, is64) {
                    if w == x { return Some((n, immr, imms)); }
                }
            }
        }
    }
    None
}

fn u(a: &[u64], i: usize) -> u32 { a.get(i).copied().unwrap_or(0) as u32 }
fn q(a: &[u64], i: usize) -> u64 { a.get(i).copied().unwrap_or(0) }
fn s(a: &[u64], i: usize) -> i64 { a.get(i).copied().unwrap_or(0) as i64 }

/// 返回编码字; Err 为与 C 版 aerr 逐字一致的错误文本。
pub fn encode(kind: u32, a: &[u64]) -> Result<u32, String> {
    let w: u64 = match kind {
        0 => { // e_arith_imm(sf,op,S,Rd,Rn,imm,shift) decode phase49 sf 前置
            let (sf, op, s_, rd, rn, imm, mut shift) = (u(a,0), u(a,1), u(a,2), u(a,3), u(a,4), q(a,5), u(a,6));
            // decode phase61: #4096 自动移位合成同 C e_arith_imm_c
            if shift == 0 && imm > 0xfff && imm & 0xfff == 0 && imm >> 12 <= 0xfff { shift = 1; }
            let v = imm >> (shift * 12);
            if v > 0xfff { return Err(format!("immediate 0x{:x} out of range for ADD/SUB", imm)); }
            ((sf as u64) << 31) | ((op as u64) << 30) | ((s_ as u64) << 29) | (0x11 << 24) |
                ((shift as u64) << 22) | (v << 10) | ((rn as u64) << 5) | rd as u64
        },
        1 => { // e_movwide(sf,opc,Rd,imm,hw) decode phase49
            let (sf, opc, rd, imm, hw) = (u(a,0), u(a,1), u(a,2), q(a,3), u(a,4));
            if imm > 0xffff { return Err(format!("move-wide immediate 0x{:x} > 16 bits", imm)); }
            ((sf as u64) << 31) | ((opc as u64) << 29) | (0x25 << 23) | ((hw as u64) << 21) |
                (imm << 5) | rd as u64
        },
        2 => { // e_logical_imm(sf,opc,Rd,Rn,imm) decode phase49 位掩码按宽度
            let (sf, opc, rd, rn, imm) = (u(a,0), u(a,1), u(a,2), u(a,3), q(a,4));
            let (n, immr, imms) = encode_bitmask(imm, sf != 0).ok_or_else(||
                format!("0x{:x} is not an AArch64 logical bitmask immediate", imm))?;
            ((sf as u64) << 31) | ((opc as u64) << 29) | (0x24 << 23) | (((n as u32) as u64) << 22) |
                ((immr as u64) << 16) | ((imms as u64) << 10) | ((rn as u64) << 5) | rd as u64
        },
        3 => { // e_bitfield(sf,opc,Rd,Rn,immr,imms)
            let (sf, opc, rd, rn, immr, imms) = (u(a,0),u(a,1),u(a,2),u(a,3),u(a,4),u(a,5));
            ((sf as u64) << 31) | ((opc as u64) << 29) | (0x26 << 23) | ((sf as u64) << 22) |
                ((immr as u64) << 16) | ((imms as u64) << 10) | ((rn as u64) << 5) | rd as u64
        },
        4 => { // e_adr(op,Rd,off)
            let (op, rd, off) = (u(a,0), u(a,1), s(a,2));
            let imm = if op != 0 { off >> 12 } else { off };
            let lo = ((imm as u64) & 3) as u32;
            let hi = (((imm as u64) >> 2) & 0x7ffff) as u32;
            ((op as u64) << 31) | ((lo as u64) << 29) | (0x10 << 24) | ((hi as u64) << 5) | rd as u64
        },
        5 => { // e_b(bl,off); 对齐检查留 C (需 A->pos)
            let (bl, off) = (u(a,0), s(a,1));
            (if bl != 0 { 0x9400_0000 } else { 0x1400_0000 }) |
                ((((off as u64) >> 2) as u32 & 0x03ff_ffff) as u64)
        },
        6 => { // e_bcond(cond,off)
            let (cond, off) = (u(a,0), s(a,1));
            0x5400_0000 | (((((off as u64) >> 2) as u32 & 0x7ffff) as u64) << 5) | cond as u64
        },
        7 => { // e_cbz(sf,nz,Rt,off)
            let (sf, nz, rt, off) = (u(a,0), u(a,1), u(a,2), s(a,3));
            ((sf as u64) << 31) | (26 << 25) | ((nz as u64) << 24) |
                (((((off as u64) >> 2) as u32 & 0x7ffff) as u64) << 5) | rt as u64
        },
        8 => { // e_tbz(nz,bit,Rt,off)
            let (nz, bit, rt, off) = (u(a,0), u(a,1), u(a,2), s(a,3));
            if bit > 63 { return Err("tbz bit > 63".into()); }
            (((((bit >> 5) & 1) as u64) << 31)) | (27 << 25) | ((nz as u64) << 24) |
                (((bit & 31) as u64) << 19) |
                (((((off as u64) >> 2) as u32 & 0x3fff) as u64) << 5) | rt as u64
        },
        9 => { // e_br(kind,Rn)
            0xd600_0000 | ((u(a,0) as u64) << 21) | (0x1f << 16) | ((u(a,1) as u64) << 5)
        },
        10 => { // e_logical_reg(sf,opc,N,shift,imm6,Rm,Rn,Rd) decode phase49
            let (sf,opc,n_,shift,imm6,rm,rn,rd) = (u(a,0),u(a,1),u(a,2),u(a,3),u(a,4),u(a,5),u(a,6),u(a,7));
            ((sf as u64) << 31) | ((opc as u64) << 29) | (0x0a << 24) | ((shift as u64) << 22) |
                ((n_ as u64) << 21) | ((rm as u64) << 16) | ((imm6 as u64) << 10) |
                ((rn as u64) << 5) | rd as u64
        },
        11 => { // e_arith_reg(sf,op,S,shift,imm6,Rm,Rn,Rd) decode phase49
            let (sf,op,s_,shift,imm6,rm,rn,rd) = (u(a,0),u(a,1),u(a,2),u(a,3),u(a,4),u(a,5),u(a,6),u(a,7));
            ((sf as u64) << 31) | ((op as u64) << 30) | ((s_ as u64) << 29) | (0x0b << 24) |
                ((shift as u64) << 22) | ((rm as u64) << 16) | ((imm6 as u64) << 10) |
                ((rn as u64) << 5) | rd as u64
        },
        12 => { // e_arith_ext(sf,op,S,option,imm3,Rm,Rn,Rd) decode phase49
            let (sf,op,s_,option,imm3,rm,rn,rd) = (u(a,0),u(a,1),u(a,2),u(a,3),u(a,4),u(a,5),u(a,6),u(a,7));
            ((sf as u64) << 31) | ((op as u64) << 30) | ((s_ as u64) << 29) | (0x0b << 24) |
                (1u64 << 21) | ((rm as u64) << 16) | ((option as u64) << 13) |
                ((imm3 as u64) << 10) | ((rn as u64) << 5) | rd as u64
        },
        13 => { // e_csel(sf,op,op2,cond,Rm,Rn,Rd) decode phase45
            let (sf,op,op2,cond,rm,rn,rd) = (u(a,0),u(a,1),u(a,2),u(a,3),u(a,4),u(a,5),u(a,6));
            ((sf as u64) << 31) | ((op as u64) << 30) | (0xd4 << 21) | ((rm as u64) << 16) |
                ((cond as u64) << 12) | ((op2 as u64) << 10) | ((rn as u64) << 5) | rd as u64
        },
        14 => { // e_dp2(sf,opcode,Rm,Rn,Rd)
            let (sf,opcode,rm,rn,rd) = (u(a,0),u(a,1),u(a,2),u(a,3),u(a,4));
            ((sf as u64) << 31) | (0xd6 << 21) | ((rm as u64) << 16) |
                ((opcode as u64) << 10) | ((rn as u64) << 5) | rd as u64
        },
        15 => { // e_dp3(sf,op54,o0,Rm,Ra,Rn,Rd)
            let (sf,op54,o0,rm,ra,rn,rd) = (u(a,0),u(a,1),u(a,2),u(a,3),u(a,4),u(a,5),u(a,6));
            ((sf as u64) << 31) | (0x1b << 24) | ((op54 as u64) << 21) |
                ((o0 as u64) << 15) | ((rm as u64) << 16) | ((ra as u64) << 10) |
                ((rn as u64) << 5) | rd as u64
        },
        16 => { // e_ldst(size,opc,Rt,Rn,off,sub)
            let (size,opc,rt,rn,off,sub) = (u(a,0),u(a,1),u(a,2),u(a,3),s(a,4),u(a,5));
            let base = ((size as u64) << 30) | (0x38 << 24) | ((opc as u64) << 22);
            if sub == 4 {
                let v = (off as u64) >> size;
                // decode phase53: 未对齐此前静默截断 (同 C)
                if off < 0 || (off & ((1i64 << size) - 1)) != 0 || v > 0xfff {
                    return Err(format!("unsigned offset {} out of range", off));
                }
                ((size as u64) << 30) | (0x39 << 24) | ((opc as u64) << 22) |
                    (v << 10) | ((rn as u64) << 5) | rt as u64
            } else if sub == 5 {
                return Err("internal: use e_ldst_reg".into());
            } else {
                if off < -256 || off > 255 {
                    return Err(format!("ldst immediate {} out of range", off));
                }
                base | ((((off as u64) & 0x1ff) as u64) << 12) | ((sub as u64) << 10) |
                    ((rn as u64) << 5) | rt as u64
            }
        },
        17 => { // e_ldst_reg(size,opc,Rt,Rn,Rm,option,Sbit)
            let (size,opc,rt,rn,rm,option,sb) = (u(a,0),u(a,1),u(a,2),u(a,3),u(a,4),u(a,5),u(a,6));
            // decode phase53: bit21 此前缺失, 寄存器偏移误编
            // unscaled 形 (C e_ldst_reg_c 有此位)
            ((size as u64) << 30) | (0x38 << 24) | ((opc as u64) << 22) |
                (1u64 << 21) |
                ((rm as u64) << 16) | ((option as u64) << 13) | ((sb as u64) << 12) |
                (2u64 << 10) | ((rn as u64) << 5) | rt as u64
        },
        18 => { // e_literal(lc,Rt,off)
            let (lc,rt,off) = (u(a,0),u(a,1),s(a,2));
            if off & 3 != 0 { return Err("literal target not aligned".into()); }
            // decode phase52: imm19 范围 (此前越界截断回绕)
            if !(-(1 << 20)..(1 << 20)).contains(&off) {
                return Err(format!("literal offset {} out of range", off));
            }
            ((lc as u64) << 30) | (0x18 << 24) |
                (((((off as u64) >> 2) as u32 & 0x7ffff) as u64) << 5) | rt as u64
        },
        19 => { // e_pair(popc,mode,L,off,Rt2,Rn,Rt)
            let (popc,mode,l,off,rt2,rn,rt) = (u(a,0),u(a,1),u(a,2),s(a,3),u(a,4),u(a,5),u(a,6));
            let scale: i64 = if popc == 2 { 8 } else { 4 };
            let imm7 = off / scale;
            if off % scale != 0 || imm7 < -64 || imm7 > 63 {
                return Err(format!("pair offset {} out of range", off));
            }
            ((popc as u64) << 30) | (0x28 << 24) | ((mode as u64) << 23) |
                ((l as u64) << 22) | ((((imm7 as u64) & 0x7f) as u64) << 15) |
                ((rt2 as u64) << 10) | ((rn as u64) << 5) | rt as u64
        },
        20 => { // e_lse_atomic(size,Acq,Rel,Rs,opc,Rn,Rt)
            let (size,acq,rel,rs,opc,rn,rt) = (u(a,0),u(a,1),u(a,2),u(a,3),u(a,4),u(a,5),u(a,6));
            ((size as u64) << 30) | (0x38 << 24) | ((acq as u64) << 23) |
                ((rel as u64) << 22) | (1u64 << 21) | ((rs as u64) << 16) |
                ((opc as u64) << 12) | ((rn as u64) << 5) | rt as u64
        },
        21 => { // e_excl(size,L,o0,Rs,Rn,Rt)
            let (size,l,o0,rs,rn,rt) = (u(a,0),u(a,1),u(a,2),u(a,3),u(a,4),u(a,5));
            ((size as u64) << 30) | (0x08 << 24) | ((l as u64) << 22) |
                ((rs as u64) << 16) | ((o0 as u64) << 15) | (31u64 << 10) |
                ((rn as u64) << 5) | rt as u64
        },
        22 => { // e_cas(size,Acq,Rel,Rs,Rn,Rt)
            let (size,acq,rel,rs,rn,rt) = (u(a,0),u(a,1),u(a,2),u(a,3),u(a,4),u(a,5));
            ((size as u64) << 30) | (0x08 << 24) | (1u64 << 23) |
                ((acq as u64) << 22) | (1u64 << 21) | ((rs as u64) << 16) |
                ((rel as u64) << 15) | (31u64 << 10) | ((rn as u64) << 5) | rt as u64
        },
        _ => return Err("unknown encode kind".into()),
    };
    Ok(w as u32)
}

/// C ABI: 统一编码入口。返回 0=成功(out 写编码字), -1=失败(err 写错误文本)。
///
/// # Safety
/// args 指向 n 个 u64, out/err 可为 NULL 之外的合法可写指针。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_encode(
    kind: u32, args: *const u64, n: usize, out: *mut u32,
    err: *mut c_char, cap: usize,
) -> c_int {
    catch_unwind(|| {
        if args.is_null() || out.is_null() { return -1; }
        let a = unsafe { std::slice::from_raw_parts(args, n.min(12)) };
        let res = if kind >= 23 { crate::enc2::encode2(kind, a) } else { encode(kind, a) };
        match res {
            Ok(w) => { unsafe { *out = w; } if !err.is_null() && cap > 0 { unsafe { *err = 0; } } 0 }
            Err(e) => {
                if !err.is_null() && cap > 0 {
                    let b = e.as_bytes();
                    let k = b.len().min(cap - 1);
                    unsafe {
                        std::ptr::copy_nonoverlapping(b.as_ptr(), err as *mut u8, k);
                        *err.add(k) = 0;
                    }
                }
                -1
            }
        }
    }).unwrap_or(-1)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn known_words() {
        assert_eq!(encode(0, &[1,0,0,0,1,0x2a,0]).unwrap(), 0x9100a820); // add x0,x1,#0x2a (估算位拼装)
        assert_eq!(encode(1, &[1,2,0,0x1234,0]).unwrap(), 0xd2824680);  // movz x0,#0x1234
    }
    #[test]
    fn bitmask_roundtrip() {
        for imm in [0xffu64, 0xffff_ffff, 0x5555_5555_5555_5555, 0x00ff_00ff_00ff_00ff] {
            let (n, r, s) = encode_bitmask(imm, true).unwrap();
            assert_eq!(decode_bitmask(n, r, s, true).unwrap(), imm, "imm={:#x}", imm);
        }
    }
    #[test]
    fn err_text() {
        assert_eq!(encode(8, &[0,64,0,0]).unwrap_err(), "tbz bit > 63");
    }
}
