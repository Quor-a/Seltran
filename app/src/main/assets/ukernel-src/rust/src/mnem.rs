//! 阶段 2 第七步: AArch64 汇编器「助记符分派查表」搬进 Rust。
//!
//! `src/uk_arm64_asm.c` 的 `asm_instruction` 主分派里 5 张
//! `static const struct` 表 + `a64_suffix` 后缀解析:
//!   kind 0 logic (and/orr/eor/ands/bic/orn/eon/bics/tst)   opc,N
//!   kind 1 condsel (csel/csinc/csinv/csneg)                op,op2
//!   kind 2 lse 原子 (ldadd..stumin, 17 项)                 opc,st
//!   kind 3 exclusive (ldxr/ldaxr/stxr/stlxr)               L,o0
//!   kind 4 ldst (str/ldr/strb/.../stur/ldur, 11 项)        size,opc
//!
//! 纯计算: 输入助记符 (kind 2/3 走前缀匹配 + 后缀解析), 输出命中表项索引、
//! 属性、后缀 Acq/Rel/sz/fixed 与前缀长度; C 侧包装据此继续原分派,
//! 表数据与查表决策均由 Rust 提供, 不再依赖 C 侧 static const 表。
//!
//! 独立裁判: `tools/rust_mnem_diff.py` 用 C 版 `mnem_table_c` /
//! `a64_suffix_c`、Rust FFI 与独立 Python 表模型三份无共享实现逐条对拍。

use std::ffi::{c_char, c_int, CStr};
use std::panic::catch_unwind;


#[repr(C)]
#[derive(Clone, Copy)]
pub struct UkRsMnemOut {
    pub rc: c_int,          // 1=命中 0=未命中 -99=参数错误
    pub idx: c_int,         // 命中表项索引
    pub a0: u32,            // 表项属性 0
    pub a1: u32,            // 表项属性 1
    pub plen: u32,          // 前缀长度 (kind 2/3)
    pub acq: u32,
    pub rel: u32,
    pub sz: u32,
    pub fixed: c_int,
    pub suffix_ok: c_int,   // 最后一条后缀解析是否成功
    pub err: [c_char; 256],
}
impl Default for UkRsMnemOut {
    fn default() -> Self {
        let mut o: Self = unsafe { std::mem::zeroed() };
        o.idx = -1;   // C 裁判未命中时为 -1
        o.sz = 3;     // C 裁判的 sz 初值
        o
    }
}

/// 严格对齐 C 的 a64_suffix: 逐字符处理, 非法字符返回 0 但
/// 已写入的 Acq/Rel/size/fixed 保持 (调用方 sz 跨表项共享)。
fn suffix(s: &[u8], acq: &mut u32, rel: &mut u32, sz: &mut u32, fixed: &mut c_int) -> c_int {
    // decode phase55: 文法 [a][l][b|h] 与 C a64_suffix_c 同口径
    // (此前任意序/重复放行 ldaddaa/ldxrbb); 失败已写字段保持。
    *acq = 0; *rel = 0; *fixed = 0;
    let mut i = 0;
    if s.get(i) == Some(&b'a') { *acq = 1; i += 1; }
    if s.get(i) == Some(&b'l') { *rel = 1; i += 1; }
    match s.get(i) {
        Some(b'b') => { *sz = 0; *fixed = 1; i += 1; }
        Some(b'h') => { *sz = 1; *fixed = 1; i += 1; }
        _ => {}
    }
    if i == s.len() { 1 } else { 0 }
}

fn exact(table: &[(&str, u32, u32)], mn: &[u8]) -> (c_int, u32, u32) {
    for (i, (n, a0, a1)) in table.iter().enumerate() {
        if n.as_bytes() == mn { return (i as c_int, *a0, *a1); }
    }
    (-1, 0, 0)
}

fn prefix(table: &[(&str, u32, u32)], mn: &[u8], o: &mut UkRsMnemOut) {
    // C 侧: unsigned Acq, Rel, sz = 3; int fixed; sz 跨表项共享
    let mut sz = 3u32;
    for (i, (n, a0, a1)) in table.iter().enumerate() {
        let nb = n.as_bytes();
        if mn.len() < nb.len() || &mn[..nb.len()] != nb { continue; }
        let mut acq = 0u32; let mut rel = 0u32; let mut fixed = 0;
        let ok = suffix(&mn[nb.len()..], &mut acq, &mut rel, &mut sz, &mut fixed);
        o.suffix_ok = ok;
        if ok == 0 { continue; }
        o.rc = 1; o.idx = i as c_int; o.a0 = *a0; o.a1 = *a1;
        o.plen = nb.len() as u32;
        o.acq = acq; o.rel = rel; o.sz = sz; o.fixed = fixed;
        return;
    }
    o.acq = 0; o.rel = 0; o.sz = sz; o.fixed = 0;
}

/// C ABI: 助记符表查询。
/// kind: 0=logic 1=condsel 2=lse 3=exclusive 4=ldst
/// # Safety
/// mn 为 NUL 结尾 C 字符串; out 指向单个 UkRsMnemOut。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_mnem_table(
    kind: u32, mn: *const c_char, out: *mut UkRsMnemOut,
) -> c_int {
    catch_unwind(|| {
        if mn.is_null() || out.is_null() { return -99; }
        let m = unsafe { CStr::from_ptr(mn).to_bytes() };
        let mut o = UkRsMnemOut::default();
        const LOGIC: &[(&str, u32, u32)] = &[
    ("and",0,0),("orr",1,0),("eor",2,0),("ands",3,0),
    ("bic",0,1),("orn",1,1),("eon",2,1),("bics",3,1),("tst",3,0),
];

        const CONDSEL: &[(&str, u32, u32)] = &[
    ("csel",0,0),("csinc",0,1),("csinv",1,0),("csneg",1,1),
];

        const LDST: &[(&str, u32, u32)] = &[
    ("str",3,0),("ldr",3,1),("strb",0,0),("ldrb",0,1),
    ("strh",1,0),("ldrh",1,1),("ldrsw",2,2),("ldrsb",0,2),("ldrsh",1,2),
    ("stur",3,0),("ldur",3,1),
    ("sturb",0,0),("ldurb",0,1),("sturh",1,0),("ldurh",1,1),
    ("ldursw",2,2),("ldursb",0,2),("ldursh",1,2),
    ("sttr",3,0),("ldtr",3,1),("sttrb",0,0),("ldtrb",0,1),
    ("sttrh",1,0),("ldtrh",1,1),("ldtrsw",2,2),("ldtrsb",0,2),
    ("ldtrsh",1,2),
];

        const LSE: &[(&str, u32, u32)] = &[
    ("ldadd",0,0),("ldclr",1,0),("ldeor",2,0),("ldset",3,0),
    ("ldsmax",4,0),("ldsmin",5,0),("ldumax",6,0),("ldumin",7,0),("swp",8,0),
    ("stadd",0,1),("stclr",1,1),("steor",2,1),("stset",3,1),
    ("stsmax",4,1),("stsmin",5,1),("stumax",6,1),("stumin",7,1),
];

        const EX: &[(&str, u32, u32)] = &[
    ("ldxr",1,0),("ldaxr",1,1),("stxr",0,0),("stlxr",0,1),
];

        match kind {
            0 => { let (i,a,b) = exact(&LOGIC, m); if i >= 0 { o.rc=1; o.idx=i; o.a0=a; o.a1=b; } }
            1 => { let (i,a,b) = exact(&CONDSEL, m); if i >= 0 { o.rc=1; o.idx=i; o.a0=a; o.a1=b; } }
            2 => prefix(&LSE, m, &mut o),
            3 => prefix(&EX, m, &mut o),
            4 => { let (i,a,b) = exact(&LDST, m); if i >= 0 { o.rc=1; o.idx=i; o.a0=a; o.a1=b; } }
            _ => { o.rc = -99; }
        }
        unsafe { *out = o; }
        0
    }).unwrap_or(-99)
}

/// C ABI: 后缀解析 (a64_suffix 的 Rust 等价)。
/// # Safety
/// s 为 NUL 结尾 C 字符串; out 指向单个 UkRsSuffixOut。
#[repr(C)]
#[derive(Clone, Copy)]
pub struct UkRsSuffixOut {
    pub ok: c_int,
    pub acq: u32,
    pub rel: u32,
    pub sz: u32,
    pub fixed: c_int,
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_mnem_suffix(
    s: *const c_char, sz_in: u32, out: *mut UkRsSuffixOut,
) -> c_int {
    catch_unwind(|| {
        if s.is_null() || out.is_null() { return -99; }
        let b = unsafe { CStr::from_ptr(s).to_bytes() };
        let mut acq = 0; let mut rel = 0; let mut sz = sz_in; let mut fixed = 0;
        let ok = suffix(b, &mut acq, &mut rel, &mut sz, &mut fixed);
        unsafe { *out = UkRsSuffixOut { ok, acq, rel, sz, fixed }; }
        0
    }).unwrap_or(-99)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn q(kind: u32, s: &[u8]) -> UkRsMnemOut {
        let mut c = s.to_vec(); c.push(0);
        let mut o = UkRsMnemOut::default();
        unsafe { uk_rs_mnem_table(kind, c.as_ptr() as *const c_char, &mut o); }
        o
    }
    #[test]
    fn exact_tables() {
        assert_eq!(q(0, b"bic").idx, 4);
        assert_eq!((q(0,b"bic").a0, q(0,b"bic").a1), (0,1));
        assert_eq!(q(4, b"ldrsw").idx, 6);
        assert_eq!(q(1, b"nope").rc, 0);
    }
    #[test]
    fn lse_prefix() {
        let o = q(2, b"ldaddalb");
        assert_eq!(o.rc, 1); assert_eq!(o.idx, 0);
        assert_eq!((o.acq, o.rel, o.sz, o.fixed), (1,1,0,1));
    }
    #[test]
    fn sz_shared_across_items() {
        // 前缀 ldadd 失败后缀 'bX' 会污染 sz=0, 后续表项共享之
        let o = q(2, b"ldaddbX");
        assert_eq!(o.rc, 0); assert_eq!(o.sz, 0);
    }
    #[test]
    fn suffix_fn() {
        let mut c = b"alh".to_vec(); c.push(0);
        let mut o = UkRsSuffixOut { ok:0, acq:0, rel:0, sz:3, fixed:0 };
        unsafe { uk_rs_mnem_suffix(c.as_ptr() as *const c_char, 3, &mut o); }
        assert_eq!((o.ok,o.acq,o.rel,o.sz,o.fixed), (1,1,1,1,1));
    }
}
