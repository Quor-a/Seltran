//! 阶段 2 第二步: AArch64 汇编器剩余 27 个 `e_*` 编码族 (SIMD/FP/SVE/SME 等)
//! 的位拼装搬进 Rust。全部是 `unsigned` 字段的纯位拼装, 无状态/错误分支,
//! 由 `tools/gen_enc2` 脚本从 `src/uk_arm64_asm.c` 的 `emit32` 表达式确定性生成,
//! 再由 `tools/rust_enc_diff.py` 的独立 Python 位拼装模型逐条对拍。
//!
//! kind 23..49 对应 `e_ldst_multi` ... `e_extr`; `uk_rs_encode` 对 kind>=23
//! 分派到本模块的 `encode2`, C 侧转发包装同样按 kind 生成。

fn u(a: &[u64], i: usize) -> u32 { a.get(i).copied().unwrap_or(0) as u32 }

pub fn encode2(kind: u32, a: &[u64]) -> Result<u32, String> {
    if kind < 23 || kind > 49 { return Err("unknown encode kind".into()); }
    let w: u64 = match kind {
        23 => ((u(a,0) as u64) << 30) | (0x0C << 24) | ((((u(a,7) != 0) || (u(a,2) != 0)) as u64) << 23) | ((u(a,1) as u64) << 22) | ((u(a,2) as u64) << 16) | ((u(a,3) as u64) << 12) | ((u(a,4) as u64) << 10) | ((u(a,5) as u64) << 5) | (u(a,6) as u64),  // e_ldst_multi(Q,L,Rm,opcode,size,Rn,Rt,post) phase31: a7 显式 post (x0 后索引), 旧输入 Rm!=0 兜底
        24 => (0x1F << 24) | ((u(a,0) as u64) << 22) | ((u(a,1) as u64) << 21) | ((u(a,2) as u64) << 16) | ((u(a,3) as u64) << 15) | ((u(a,4) as u64) << 10) | ((u(a,5) as u64) << 5) | (u(a,6) as u64),  // e_fma3(type,neg,Rm,sub,Ra,Rn,Rd)
        25 => ((u(a,0) as u64) << 30) | (0x0D << 24) | ((u(a,1) as u64) << 23) | ((u(a,2) as u64) << 22) | ((u(a,3) as u64) << 21) | ((u(a,4) as u64) << 16) | ((u(a,5) as u64) << 13) | ((u(a,6) as u64) << 12) | ((u(a,7) as u64) << 10) | ((u(a,8) as u64) << 5) | (u(a,9) as u64),  // e_ldst_lane(Q,post,L,R,Rm,opcode,S,size,Rn,Rt)
        26 => (0x1E << 24) | ((u(a,0) as u64) << 22) | (1 << 21) | ((u(a,1) as u64) << 13) | (1 << 12) | (u(a,2) as u64),  // e_fmovimm(type,imm8,Rd)
        27 => (0x1E << 24) | ((u(a,0) as u64) << 22) | (1 << 21) | ((u(a,1) as u64) << 16) | (8 << 10) | ((u(a,2) as u64) << 5) | ((u(a,3) as u64) << 4) | ((u(a,4) as u64) << 3),  // e_fcmp(type,Rm,Rn,op,zero)
        28 => (0x1E << 24) | ((u(a,0) as u64) << 22) | (1 << 21) | ((u(a,1) as u64) << 16) | ((u(a,2) as u64) << 12) | (3 << 10) | ((u(a,3) as u64) << 5) | (u(a,4) as u64),  // e_fcsel(type,Rm,cond,Rn,Rd)
        29 => (0x1E << 24) | ((u(a,0) as u64) << 22) | (1 << 21) | ((u(a,1) as u64) << 16) | ((u(a,2) as u64) << 12) | (1 << 10) | ((u(a,3) as u64) << 5) | ((u(a,4) as u64) << 4) | (u(a,5) as u64),  // e_fccmp(type,Rm,cond,Rn,op,nzcv)
        30 => ((u(a,0) as u64) << 30) | ((u(a,1) as u64) << 29) | (0x0F << 24) | ((u(a,2) as u64) << 19) | ((u(a,3) as u64) << 16) | ((u(a,4) as u64) << 11) | (1 << 10) | ((u(a,5) as u64) << 5) | (u(a,6) as u64),  // e_shift_imm(Q,U,immh,immb,opc5,Rn,Rd)
        31 => ((u(a,0) as u64) << 30) | ((u(a,1) as u64) << 29) | (0x0E << 24) | ((u(a,2) as u64) << 22) | (1 << 21) | ((u(a,4) as u64) << 16) | ((u(a,3) as u64) << 11) | (1 << 10) | ((u(a,5) as u64) << 5) | (u(a,6) as u64),  // e_adv3(Q,U,size,op5,Rm,Rn,Rd)
        32 => ((u(a,0) as u64) << 30) | (0x0E << 24) | ((u(a,1) as u64) << 23) | ((u(a,2) as u64) << 22) | (1 << 21) | ((u(a,3) as u64) << 16) | (26 << 11) | (1 << 10) | ((u(a,4) as u64) << 5) | (u(a,5) as u64),  // e_fp3(Q,U,sz,Rm,Rn,Rd)
        33 => ((u(a,0) as u64) << 30) | (0x0E << 24) | ((u(a,1) as u64) << 16) | ((u(a,2) as u64) << 11) | (1 << 10) | ((u(a,3) as u64) << 5) | (u(a,4) as u64),  // e_copy(Q,imm5,imm4,Rn,Rd)
        34 => (0x1E << 24) | ((u(a,0) as u64) << 22) | (1 << 21) | ((u(a,1) as u64) << 16) | ((u(a,2) as u64) << 12) | (2 << 10) | ((u(a,3) as u64) << 5) | (u(a,4) as u64),  // e_fp2(type,Rm,opc4,Rn,Rd)
        35 => (0x1E << 24) | ((u(a,0) as u64) << 22) | (1 << 21) | ((u(a,1) as u64) << 15) | (16 << 10) | ((u(a,2) as u64) << 5) | (u(a,3) as u64),  // e_fp1(type,opc6,Rn,Rd)
        36 => ((u(a,0) as u64) << 31) | (0x1E << 24) | ((u(a,1) as u64) << 22) | (1 << 21) | ((u(a,2) as u64) << 19) | ((u(a,3) as u64) << 16) | ((u(a,4) as u64) << 5) | (u(a,5) as u64),  // e_cvt(sf,type,rmode,opc3,Rn,Rd)
        37 => ((u(a,0) as u64) << 30) | (0x0E << 24) | ((u(a,1) as u64) << 29) | ((u(a,2) as u64) << 23) | (2 << 21) | ((u(a,4) as u64) << 16) | ((u(a,3) as u64) << 10) | ((u(a,5) as u64) << 5) | (u(a,6) as u64),  // e_fp16v(Q,Abit,U,opc,Rm,Rn,Rd)
        38 => { // e_fp16be(scalar,Q,U,opc,index,Rm,Rn,Rd)
            let (sc,q,uu,opc,index,rm,rn,rd) = (u(a,0) as u64,u(a,1) as u64,u(a,2) as u64,
                u(a,3) as u64,u(a,4) as u64,u(a,5) as u64,u(a,6) as u64,u(a,7) as u64);
            let m = index & 1; let l = (index >> 1) & 1; let h = (index >> 2) & 1;
            let base = if sc != 0 { 0x5f << 24 } else { (q << 30) | (0x0f << 24) };
            base | (uu << 29) | (l << 21) | (m << 20) | (rm << 16) |
                (opc << 12) | (h << 11) | (rn << 5) | rd
        },
        39 => ((u(a,0) as u64) << 30) | ((u(a,1) as u64) << 29) | (0x0E << 24) | ((u(a,2) as u64) << 23) | (0x18 << 17) | ((u(a,3) as u64) << 12) | (1 << 11) | ((u(a,4) as u64) << 5) | (u(a,5) as u64),  // e_fpacross(Q,U,min,opc,Rn,Rd)
        40 => (0x5E << 24) | ((u(a,0) as u64) << 29) | ((u(a,2) as u64) << 23) | ((u(a,1) as u64) << 22) | (0x18 << 17) | ((u(a,3) as u64) << 12) | (1 << 11) | ((u(a,4) as u64) << 5) | (u(a,5) as u64),  // e_fppair(U,sz,min,opc,Rn,Rd)
        41 => ((u(a,0) as u64) << 30) | (1 << 29) | (0x0E << 24) | ((u(a,1) as u64) << 22) | (0x10 << 17) | (0x13 << 12) | (2 << 10) | ((u(a,2) as u64) << 5) | (u(a,3) as u64),  // e_shll(Q,size,Rn,Rd)
        42 => ((u(a,0) as u64) << 30) | (0x0E << 24) | ((u(a,1) as u64) << 22) | ((u(a,2) as u64) << 16) | ((u(a,3) as u64) << 12) | (2 << 10) | ((u(a,4) as u64) << 5) | (u(a,5) as u64),  // e_perm(Q,size,Rm,opc3,Rn,Rd)
        43 => ((u(a,0) as u64) << 30) | (0x0E << 24) | ((u(a,1) as u64) << 16) | ((u(a,2) as u64) << 13) | ((u(a,3) as u64) << 12) | ((u(a,4) as u64) << 5) | (u(a,5) as u64),  // e_tbl(Q,Rm,len,op,Rn,Rd)
        44 => ((u(a,0) as u64) << 30) | (1 << 29) | (0x0E << 24) | ((u(a,1) as u64) << 16) | ((u(a,2) as u64) << 11) | ((u(a,3) as u64) << 5) | (u(a,4) as u64),  // e_ext(Q,Rm,imm4,Rn,Rd)
        45 => ((u(a,0) as u64) << 30) | ((u(a,1) as u64) << 29) | (0x0F << 24) | ((((u(a,4) as u64) >> 5) & 7) << 16) | ((u(a,2) as u64) << 12) | ((u(a,3) as u64) << 11) | (1 << 10) | (((u(a,4) as u64) & 31) << 5) | (u(a,5) as u64),  // e_modi(Q,op,cmode,o2,imm8,Rd)
        46 => ((u(a,0) as u64) << 30) | ((u(a,1) as u64) << 29) | (0x0E << 24) | ((u(a,2) as u64) << 22) | (0x18 << 17) | ((u(a,3) as u64) << 12) | (1 << 11) | ((u(a,4) as u64) << 5) | (u(a,5) as u64),  // e_intacross(Q,U,size,opc,Rn,Rd)
        47 => ((u(a,0) as u64) << 30) | ((u(a,1) as u64) << 29) | (0x0E << 24) | ((u(a,2) as u64) << 22) | (1 << 21) | ((u(a,3) as u64) << 16) | ((u(a,4) as u64) << 11) | (1 << 10) | ((u(a,5) as u64) << 5) | (u(a,6) as u64),  // e_pair3(Q,U,size,Rm,opc,Rn,Rd)
        48 => ((u(a,0) as u64) << 31) | (1 << 30) | (0xD6 << 21) | ((u(a,1) as u64) << 10) | ((u(a,2) as u64) << 5) | (u(a,3) as u64),  // e_dp1(sf,opcode,Rn,Rd)
        49 => ((u(a,0) as u64) << 31) | (0x27 << 23) | ((u(a,0) as u64) << 22) | ((u(a,1) as u64) << 16) | ((u(a,2) as u64) << 10) | ((u(a,3) as u64) << 5) | (u(a,4) as u64),  // e_extr(sf,Rm,imms,Rn,Rd)
        _ => return Err("unknown encode kind".into()),
    };
    Ok(w as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn known() {
        // e_fmovimm 位拼装形状: (0x1e<<24)|(type<<22)|(1<<21)|(imm8<<13)|(1<<12)|Rd
        assert_eq!(encode2(26, &[0,0x70,0]).unwrap(), 0x1e2e1000);
    }
}
