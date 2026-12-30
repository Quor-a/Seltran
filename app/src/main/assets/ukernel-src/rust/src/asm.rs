//! 阶段 1 第四步: 自研字节码 .ukl 汇编器搬进 Rust。
//!
//! 与 `src/ukernel.c` 的 `uk_assemble` 逐行对齐 (OPS 表 / form 分派 /
//! split_args / split_ws / unquote / 两遍引用修正 / 错误文本逐字一致),
//! 但用 `Vec`/`String`/`Result` 消除 C 侧的 4 个手工 realloc 数组、
//! `goto done` 链与全局 `uk_asm_membuf` 副作用。
//!
//! 独立裁判: `tools/rust_asm_diff.py` 用 C 版、`uk_rs_assemble` FFI 与
//! 独立 Python 汇编模型三份无共享实现, 对全部 .ukl 示例 + 合成边界样本
//! 逐条比对 code/mem/files/错误文本, 不是自己验证自己。
//!
//! C ABI: `uk_rs_assemble` 返回 opaque AsmResult handle (所有权归 C,
//! `uk_rs_asm_close` 释放); getter 全部返回 Rust 侧只读指针, C 复制后用。

use std::ffi::{c_char, c_int, CStr};
use std::panic::catch_unwind;

pub const UK_MEM: usize = 65536;
#[derive(Default, Clone, Debug)]
pub struct InitFile { pub path: Vec<u8>, pub ctx: Vec<u8>, pub content: Vec<u8> }
#[derive(Default, Debug)]
pub struct AsmResult {
    pub code: Vec<u32>,          // [w0, imm] * ncode
    pub ncode: u32,
    pub mem: Vec<u8>,            // UK_MEM 字节 (含未用零)
    pub memused: u32,
    pub files: Vec<InitFile>,
}

#[derive(Default)]
struct Insn { w0: u32, imm: i32, r: String, isref: bool, issym: bool, line: u32 }
#[derive(Default)]
struct Label { name: String, idx: u32 }
#[derive(Default)]
struct Sym { name: String, addr: u32 }

fn trim(s: &str) -> &str { s.trim_matches(|c: char| c.is_ascii_whitespace()) }

fn parse_reg(s: &str) -> Option<u8> {
    let b = s.as_bytes();
    if b.is_empty() || (b[0] != b'r' && b[0] != b'R') { return None; }
    let v: i64 = s[1..].parse().ok()?;
    if !(0..=15).contains(&v) { return None; }
    Some(v as u8)
}

/// 对齐 C 的 strtoll(s,&e,0): 支持 0x/0 前缀与 +/-, 范围 int32。
fn parse_num(s: &str) -> Option<i32> {
    if s.is_empty() { return None; }
    let (neg, t) = if let Some(x) = s.strip_prefix('-') { (true, x) }
                   else if let Some(x) = s.strip_prefix('+') { (false, x) }
                   else { (false, s) };
    // decode phase99: 0b/0B 二进制
    let (radix, d) = if let Some(x) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) { (16, x) }
                     else if let Some(x) = t.strip_prefix("0b").or_else(|| t.strip_prefix("0B")) { (2, x) }
                     else if t.len() > 1 && t.starts_with('0') { (8, &t[1..]) }
                     else { (10, t) };
    if d.is_empty() { return None; }
    let n = i64::from_str_radix(d, radix).ok()?;
    let n = if neg { -n } else { n };
    if n < i32::MIN as i64 || n > i32::MAX as i64 { return None; }
    Some(n as i32)
}

/// 对齐 C 的 split_args: 最多 4 段, 逗号切分, 每段 trim, 去掉尾部空段。
fn split_args(s: &str) -> (Vec<String>, bool) {
    // 第二阶段对齐 C: >4 段为 over 哨兵, 调用方按操作数过多报错
    let all: Vec<String> = s.split(',').map(trim).map(str::to_owned).collect();
    let over = all.len() > 4;
    let mut v: Vec<String> = all.into_iter().take(4).collect();
    while v.last().map_or(false, |x| x.is_empty()) { v.pop(); }
    (v, over)
}

/// 对齐 C 的 split_ws: 按空白/逗号切分但保留引号内内容, 最多 4 段。
fn split_ws(s: &str) -> Vec<String> {
    let b = s.as_bytes();
    let mut i = 0usize; let mut out = Vec::new();
    while i < b.len() && out.len() < 4 {
        while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b',') { i += 1; }
        if i >= b.len() { break; }
        let st = i;
        if b[i] == b'"' {
            i += 1;
            while i < b.len() && b[i] != b'"' {
                if b[i] == b'\\' && i + 1 < b.len() { i += 1; }
                i += 1;
            }
            if i < b.len() { i += 1; }
        } else {
            while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b',' { i += 1; }
        }
        out.push(String::from_utf8_lossy(&b[st..i]).into_owned());
        // 对齐 C 的 `if (*p) { *e = 0; p = e + 1; }`: 额外消费一个分隔符字符
        if i < b.len() { i += 1; }
    }
    out
}

/// 对齐 C 的 unquote: 去首尾引号, 处理 \n \t \r \0 与任意转义字符。
fn unquote(s: &str) -> Vec<u8> {
    let mut t = s.as_bytes().to_vec();
    if t.len() >= 2 && t[0] == b'"' && t[t.len()-1] == b'"' {
        t.pop(); t.remove(0);
    }
    let mut o = Vec::with_capacity(t.len());
    let mut i = 0;
    while i < t.len() {
        if t[i] == b'\\' && i + 1 < t.len() {
            i += 1;
            o.push(match t[i] { b'n' => b'\n', b't' => b'\t', b'r' => b'\r', b'0' => 0, x => x });
        } else { o.push(t[i]); }
        i += 1;
    }
    o
}

fn err_at(lineno: u32, what: &str) -> String { format!("line {}: {}", lineno, what) }

pub fn assemble(text: &str) -> Result<AsmResult, String> {
const OP_NAMES: [(&str, u8, u8); 37] = [
    ("nop",0,0),("loadi",1,1),("mov",2,2),("add",3,3),("sub",4,3),
    ("mul",5,3),("and",6,3),("or",7,3),("xor",8,3),("shl",9,3),("shr",10,3),
    ("div",11,3),("mod",12,3),
    ("addi",13,4),("subi",14,4),("muli",15,4),("divi",16,4),("modi",17,4),
    ("andi",18,4),("ori",19,4),("xori",20,4),
    ("cmp",21,2),("jmp",22,5),("jz",23,5),("jnz",24,5),("jg",25,5),("jl",26,5),
    ("call",27,5),("ret",28,0),("push",29,7),("pop",30,7),
    ("load",31,4),("store",32,4),("loadw",33,4),("storew",34,4),
    ("syscall",35,0),("halt",36,6),
];

    let mut ins: Vec<Insn> = Vec::new();
    let mut labs: Vec<Label> = Vec::new();
    let mut syms: Vec<Sym> = Vec::new();
    let mut files: Vec<InitFile> = Vec::new();
    let mut mem = vec![0u8; UK_MEM];
    // S0 (phase20): .str 基址上移, 首字符串不再合法占用地址 0
    // (NULL 精确拦截同源; src/ukernel.c uk_assemble_c 同步)。
    // 真机回归: 基址 4096 与 .ukl printu 缓冲/scratch 重叠踩坏首串,
    // 布局 [0,4096) NULL 页 / [4096,16384) scratch / .str 自 16384 起。
    let mut memused = 16384usize;
    let mut lineno = 0u32;

    for raw in text.split('\n') {
        // C 的 strtok_r(...,"\n") 会把 \r 留在行尾, trim 会去掉
        lineno += 1;
        let mut s = trim(raw).to_owned();
        if s.is_empty() || s.starts_with(';') || s.starts_with('#') { continue; }
        if let Some(c) = s.find(';') { s.truncate(c); }
        let s = trim(&s).to_owned();
        if s.is_empty() { continue; }
        // 标签: 冒号必须在行尾
        if s.ends_with(':') && s.find(':') == Some(s.len()-1) {
            let nm = trim(&s[..s.len()-1]).to_owned();
            if nm.is_empty() || nm.len() >= 64 {
                return Err(err_at(lineno, "bad label name (empty or >=64)"));
            }
            if labs.iter().any(|x| x.name == nm) {
                return Err(err_at(lineno, &format!("duplicate label '{}'", nm)));
            }
            labs.push(Label { name: nm, idx: ins.len() as u32 });
            continue;
        }
        let sp = s.find(|c: char| c.is_ascii_whitespace()).unwrap_or(s.len());
        let name = &s[..sp];
        if name.len() >= 32 { return Err(err_at(lineno, "bad mnemonic")); }
        let rest = trim(&s[sp..]);
        if name == ".str" || name == ".file" {
            let a = split_ws(rest);
            if name == ".str" {
                if a.len() < 2 { return Err(err_at(lineno, ".str needs name,\"text\"")); }
                let mut val = unquote(&a[1]);
                // 对齐 C 的 strlen(val): 首个内嵌 NUL 处截断
                if let Some(z) = val.iter().position(|&x| x == 0) { val.truncate(z); }
                let addr = memused;
                let l = val.len() + 1;
                if addr + l > UK_MEM { return Err(err_at(lineno, ".str out of memory")); }
                if a[0].len() >= 64 { return Err(err_at(lineno, ".str name >=64")); }
                if syms.iter().any(|x| x.name == a[0]) {
                    return Err(err_at(lineno, &format!("duplicate .str name '{}'", a[0])));
                }
                mem[addr..addr + val.len()].copy_from_slice(&val);
                memused += l;                        // 末尾 NUL 由 vec 初值提供
                syms.push(Sym { name: a[0].clone(), addr: addr as u32 });
            } else {
                if a.len() < 3 { return Err(err_at(lineno, ".file needs \"path\",\"ctx\",\"content\"")); }
                let mut f = InitFile::default();
                f.path = unquote(&a[0]); f.ctx = unquote(&a[1]); f.content = unquote(&a[2]);
                // C 侧固定数组按 snprintf("%s") 复制, 在首个 NUL 与容量处截断
                f.path.truncate(f.path.iter().position(|&x| x == 0).unwrap_or(f.path.len()));
                f.ctx.truncate(f.ctx.iter().position(|&x| x == 0).unwrap_or(f.ctx.len()));
                f.content.truncate(f.content.iter().position(|&x| x == 0).unwrap_or(f.content.len()));
                if f.path.len() >= 128 || f.ctx.len() >= 128 || f.content.len() >= 1024 {
                    return Err(err_at(lineno,
                        ".file field too long (path/ctx<128, content<1024)"));
                }
                files.push(f);
            }
            continue;
        }
        let od = OP_NAMES.iter().find(|x| x.0 == name)
            .ok_or_else(|| err_at(lineno, &format!("unknown op '{}'", name)))?;
        let (op, form) = (od.1, od.2);
        let (a, over) = split_args(rest);
        let want = [0usize, 2, 2, 3, 3, 1, 1, 1][form as usize];
        if over || a.len() != want {
            return Err(err_at(lineno, &format!(
                "'{}' expects {} operands, got {}", name, want,
                if over { 5 } else { a.len() })));
        }
        let mut z = Insn { line: lineno, ..Default::default() };
        let (mut ra, mut rb, mut rc) = (0u8, 0u8, 0u8);
        match form {
            0 => {},
            6 => z.imm = a.first().and_then(|x| parse_num(x))
                    .ok_or_else(|| err_at(lineno, "expected imm"))?,
            1 | 4 => {
                let need = if form == 1 { 2 } else { 3 };
                if a.len() < need { return Err(err_at(lineno, "bad operands")); }
                ra = parse_reg(&a[0]).ok_or_else(|| err_at(lineno, "bad operands"))?;
                if form == 4 { rb = parse_reg(&a[1]).ok_or_else(|| err_at(lineno, "bad reg"))?; }
                let last = &a[if form == 1 { 1 } else { 2 }];
                if let Some(x) = last.strip_prefix('@') {
                    if x.len() >= 64 { return Err(err_at(lineno, "symbol ref >=64")); }
                    z.r = x.to_owned(); z.issym = true; }
                else { z.imm = parse_num(last)
                    .ok_or_else(|| err_at(lineno, &format!("bad immediate '{}'", last)))?; }
            },
            2 | 3 => {
                let need = if form == 2 { 2 } else { 3 };
                if a.len() < need { return Err(err_at(lineno, "bad regs")); }
                ra = parse_reg(&a[0]).ok_or_else(|| err_at(lineno, "bad regs"))?;
                rb = parse_reg(&a[1]).ok_or_else(|| err_at(lineno, "bad regs"))?;
                if form == 3 { rc = parse_reg(&a[2]).ok_or_else(|| err_at(lineno, "bad regs"))?; }
            },
            7 => { if a.is_empty() { return Err(err_at(lineno, "bad reg")); }
                   ra = parse_reg(&a[0]).ok_or_else(|| err_at(lineno, "bad reg"))?; },
            5 => { if a.is_empty() || a[0].is_empty() || a[0].len() >= 64 {
                       return Err(err_at(lineno, "missing/too-long label")); }
                   z.r = a[0].clone(); z.isref = true; },
            _ => {},
        }
        z.w0 = op as u32 | ((ra as u32) << 8) | ((rb as u32) << 16) | ((rc as u32) << 24);
        ins.push(z);
    }
    // 第二遍: 修正符号与标签引用
    for z in ins.iter_mut() {
        if z.issym {
            z.imm = syms.iter().find(|x| x.name == z.r)
                .ok_or_else(|| err_at(z.line, &format!("unknown symbol @{}", z.r)))?.addr as i32;
        } else if z.isref {
            z.imm = labs.iter().find(|x| x.name == z.r)
                .ok_or_else(|| err_at(z.line, &format!("unknown label {}", z.r)))?.idx as i32;
        }
    }
    let mut code = Vec::with_capacity(ins.len() * 2 + 2);
    for z in &ins { code.push(z.w0); code.push(z.imm as u32); }
    Ok(AsmResult { code, ncode: ins.len() as u32, mem, memused: memused as u32, files })
}

// ---------------- FFI ----------------

fn copy_out(src: &[u8], out: *mut c_char, cap: usize) {
    if out.is_null() || cap == 0 { return; }
    let n = src.len().min(cap - 1);
    // SAFETY: 调用方保证 out 有 cap 字节可写
    unsafe {
        std::ptr::copy_nonoverlapping(src.as_ptr(), out as *mut u8, n);
        *out.add(n) = 0;
    }
}

/// C ABI: 汇编 .ukl 文本。返回 opaque handle, 失败返回 NULL 并把错误写 err
/// (错误文本与 C 的 uk_assemble 逐字一致)。
///
/// # Safety
/// text 必须是 NUL 结尾 C 字符串; err 指向至少 cap 字节可写内存。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_assemble(
    text: *const c_char, err: *mut c_char, cap: usize,
) -> *mut std::ffi::c_void {
    catch_unwind(|| {
        if text.is_null() || err.is_null() || cap == 0 { return std::ptr::null_mut(); }
        let t = match CStr::from_ptr(text).to_str() { Ok(s) => s, Err(_) => {
            copy_out(b"invalid utf-8", err, cap); return std::ptr::null_mut(); } };
        match assemble(t) {
            Ok(r) => { unsafe { *err = 0; } Box::into_raw(Box::new(r)) as *mut std::ffi::c_void }
            Err(e) => { copy_out(e.as_bytes(), err, cap); std::ptr::null_mut() }
        }
    }).unwrap_or(std::ptr::null_mut())
}

/// # Safety
/// h 必须来自 uk_rs_assemble 且未 close。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_asm_close(h: *mut std::ffi::c_void) {
    let _ = catch_unwind(|| {
        if !h.is_null() { unsafe { drop(Box::from_raw(h as *mut AsmResult)); } }
    });
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_asm_ncode(h: *mut std::ffi::c_void) -> u32 {
    catch_unwind(|| if h.is_null() { 0 } else { unsafe { (&*(h as *const AsmResult)).ncode } }).unwrap_or(0)
}

/// 返回 code 数组只读指针 (长度 2*ncode 个 u32), C 侧复制后用。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_asm_code(h: *mut std::ffi::c_void) -> *const u32 {
    catch_unwind(|| if h.is_null() { std::ptr::null() }
                 else { unsafe { (&*(h as *const AsmResult)).code.as_ptr() } }).unwrap_or(std::ptr::null())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_asm_memused(h: *mut std::ffi::c_void) -> u32 {
    catch_unwind(|| if h.is_null() { 0 } else { unsafe { (&*(h as *const AsmResult)).memused } }).unwrap_or(0)
}

/// 返回 UK_MEM 字节内存初值只读指针 (仅前 memused 有效, 其余为零)。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_asm_mem(h: *mut std::ffi::c_void) -> *const u8 {
    catch_unwind(|| if h.is_null() { std::ptr::null() }
                 else { unsafe { (&*(h as *const AsmResult)).mem.as_ptr() } }).unwrap_or(std::ptr::null())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_asm_nfiles(h: *mut std::ffi::c_void) -> u32 {
    catch_unwind(|| if h.is_null() { 0 } else { unsafe { (&*(h as *const AsmResult)).files.len() as u32 } }).unwrap_or(0)
}

/// 复制第 i 个 .file 条目的 path/ctx/content 到 C 的固定数组 (逐字段 NUL 结尾)。
/// # Safety
/// h 为存活 handle; 三个 out 指针各自指向声明的容量字节可写内存。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_asm_file(
    h: *mut std::ffi::c_void, i: u32,
    out_path: *mut c_char, path_cap: usize,
    out_ctx: *mut c_char, ctx_cap: usize,
    out_content: *mut c_char, content_cap: usize,
) -> c_int {
    catch_unwind(|| {
        if h.is_null() { return -1; }
        let r = unsafe { &*(h as *const AsmResult) };
        let f = match r.files.get(i as usize) { Some(f) => f, None => return -1 };
        copy_out(&f.path, out_path, path_cap);
        copy_out(&f.ctx, out_ctx, ctx_cap);
        copy_out(&f.content, out_content, content_cap);
        0
    }).unwrap_or(-1)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn simple() {
        let r = assemble("loadi r1, 0x2a\nhalt 7\n").unwrap();
        assert_eq!(r.ncode, 2);
        assert_eq!(r.code, vec![1 | (1 << 8), 42, 36, 7]);
    }
    #[test]
    fn label_err() {
        assert!(assemble("jmp nowhere\n").unwrap_err().contains("unknown label nowhere"));
    }
    #[test]
    fn str_sym() {
        let r = assemble(".str msg \"hi\\n\"\nloadi r1, @msg\n").unwrap();
        assert_eq!(r.ncode, 1);
        assert_eq!(r.code[1], 16384);   // @msg -> .str 基址 16384 (S0)
        assert_eq!(&r.mem[16384..16388], b"hi\n\0");
    }
}
