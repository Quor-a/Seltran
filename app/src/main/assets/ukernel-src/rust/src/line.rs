//! 阶段 2 第四步: AArch64 汇编器「行级前端」搬进 Rust。
//!
//! `src/uk_arm64_asm.c` 的 `asm_line` 里除 `asm_instruction` 之外的全部切片:
//! 注释剥离 (保护字符串引号)、标签提取与 4 字节对齐、`.align`/`.space`/
//! `.equ`/`.str`/`.ascii`/`.quad`/`.word`/`.byte` 伪指令解析与字节展开、
//! `<name>_len` 常量登记、错误文本。纯函数: 输入一行 + pos/pass/符号表,
//! 输出 `UkRsLineOut` (标签/常量/待发射字节/剩余指令/错误), 由 C 侧
//! `asm_line` 包装执行真实发射 (`emit_zeros`/`emit_bytes`/`sym_add`/
//! `asm_instruction`), 状态与容量检查仍留 C。
//!
//! 独立裁判: `tools/rust_line_diff.py` 用 C 版 `asm_line_c`、Rust FFI 与
//! 独立 Python 行解析模型三份无共享实现逐条对拍。

use crate::parse::parse_expr;
use crate::parse::Sym;
use std::ffi::{c_char, c_int, CStr};
use std::panic::catch_unwind;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct UkRsLineOut {
    pub rc: c_int,
    pub err: [c_char; 256],
    pub mn: [c_char; 64],
    pub rest: [c_char; 1024],
    pub has_instr: c_int,
    pub pad: u32,
    pub nlabels: u32,
    pub label_names: [[c_char; 80]; 8],
    pub label_addrs: [u32; 8],
    pub nconsts: u32,
    pub const_names: [[c_char; 96]; 8],
    pub const_vals: [u64; 8],
    pub nsetconst: u32,
    pub setconst_names: [[c_char; 80]; 8],
    pub setconst_vals: [u64; 8],
    pub nbytes: u32,
    pub bytes: [u8; 2048],
}

impl Default for UkRsLineOut {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

fn is_space(c: u8) -> bool { matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') }
fn trim(b: &[u8]) -> &[u8] {
    let mut a = 0; let mut z = b.len();
    while a < z && is_space(b[a]) { a += 1; }
    while z > a && is_space(b[z - 1]) { z -= 1; }
    &b[a..z]
}
fn skipws(b: &[u8]) -> &[u8] {
    let mut a = 0;
    while a < b.len() && is_space(b[a]) { a += 1; }
    &b[a..]
}
fn cstr(s: &[u8], out: &mut [c_char]) {
    let n = s.len().min(out.len() - 1);
    for i in 0..n { out[i] = s[i] as c_char; }
    out[n] = 0;
}
fn seterr(o: &mut UkRsLineOut, e: &str) { o.rc = -1; cstr(e.as_bytes(), &mut o.err); }
fn has_sym(syms: &[Sym], name: &[u8]) -> bool {
    syms.iter().any(|q| q.name.as_bytes() == name)
}

fn push_label(o: &mut UkRsLineOut, name: &[u8], addr: u32) {
    let i = o.nlabels as usize;
    if i < 8 { cstr(name, &mut o.label_names[i]); o.label_addrs[i] = addr; o.nlabels += 1; }
}
fn push_const(o: &mut UkRsLineOut, name: &[u8], val: u64) {
    let i = o.nconsts as usize;
    if i < 8 { cstr(name, &mut o.const_names[i]); o.const_vals[i] = val; o.nconsts += 1; }
}
fn push_setconst(o: &mut UkRsLineOut, name: &[u8], val: u64) {
    let i = o.nsetconst as usize;
    if i < 8 { cstr(name, &mut o.setconst_names[i]); o.setconst_vals[i] = val; o.nsetconst += 1; }
}
fn push_bytes(o: &mut UkRsLineOut, b: &[u8]) -> bool {
    let i = o.nbytes as usize;
    if i + b.len() > 2048 { seterr(o, "image too large"); return false; }
    o.bytes[i..i+b.len()].copy_from_slice(b);
    o.nbytes += b.len() as u32;
    true
}

/// 解析一行 (不含换行符)。syms 为 (name, is_const?val:addr) 平行表。
/// 返回 UkRsLineOut; 失败时 rc=-1 且 err 为与 C 版 aerr 逐字一致的文本。
pub fn line(text: &str, pos0: u32, pass: i32, syms: &[Sym]) -> UkRsLineOut {
    let mut o = UkRsLineOut::default();
    let mut b = text.as_bytes().to_vec();
    // 去注释 (保护字符串)
    let mut instr = false; let mut cut = None;
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'"' { instr = !instr; }
        if !instr && (b[i] == b';' || (b[i] == b'/' && i + 1 < b.len() && b[i+1] == b'/')) {
            cut = Some(i); break;
        }
        i += 1;
    }
    if let Some(k) = cut { b.truncate(k); }
    let mut p = trim(&b).to_vec();
    if p.is_empty() { return o; }
    let mut pos = pos0;

    // 标签循环
    loop {
        let mut inq = false; let mut colon = None;
        for (j, &c) in p.iter().enumerate() {
            if c == b'"' { inq = !inq; }
            else if c == b':' && !inq { colon = Some(j); break; }
        }
        let ci = match colon { Some(x) => x, None => break };
        if ci >= 80 { seterr(&mut o, "label too long"); return o; }
        let name = trim(&p[..ci]).to_vec();
        if name.is_empty() || name.contains(&b' ') || name.contains(&b'\t') { break; }
        // 标签指向指令, 先 4 字节对齐
        let pad = (4 - (pos % 4)) % 4;
        pos += pad;
        if pad > 0 { o.pad = pad; }  // 对齐后 pos 是 4 倍数, 后续标签 pad 恒 0, 不覆盖
        if pass == 1 {
            if has_sym(syms, &name) {
                seterr(&mut o, &format!("duplicate label '{}'", String::from_utf8_lossy(&name)));
                return o;
            }
            push_label(&mut o, &name, pos);
        }
        p = skipws(&p[ci+1..]).to_vec();
        if p.is_empty() { return o; }
    }

    // snprintf(buf,1024,"%s",p) 截断
    let buf = &p[..p.len().min(1023)];
    let mut sp = 0;
    while sp < buf.len() && !is_space(buf[sp]) { sp += 1; }
    let mn = &buf[..sp];
    let rest = if sp < buf.len() { skipws(&buf[sp+1..]) } else { &[] };

    // ---- 数据伪指令 ----
    if mn == b".align" {
        let v = match parse_expr(&String::from_utf8_lossy(rest), syms, pass) {
            Some(x) => x, None => { seterr(&mut o, "bad .align"); return o; }
        };
        let a = v as u32;
        if a == 0 || (a & (a - 1)) != 0 { seterr(&mut o, ".align must be power of 2"); return o; }
        let pad = (a - (pos % a)) % a;
        /* 标签循环的对齐 pad 不能丢: C 包装单次 emit_zeros(o.pad),
         * 两处都是补零, 累计等价; 覆盖会让 `.Lfoo: .align 8` 镜像偏移。 */
        o.pad += pad;
        return o;
    }
    if mn == b".space" {
        let v = match parse_expr(&String::from_utf8_lossy(rest), syms, pass) {
            Some(x) => x, None => { seterr(&mut o, "bad .space"); return o; }
        };
        let n = (v as u32) as usize;
        if n > 2048 { seterr(&mut o, "image too large"); return o; }
        if !push_bytes(&mut o, &vec![0u8; n]) { return o; }
        return o;
    }
    if mn == b".equ" {
        let mut q = 0;
        while q < rest.len() && !is_space(rest[q]) { q += 1; }
        if q >= 80 || q == 0 { seterr(&mut o, "bad .equ"); return o; }
        let name = trim(&rest[..q]).to_vec();
        let e = skipws(&rest[q..]);
        if pass == 1 { push_const(&mut o, &name, 0); }
        else {
            match parse_expr(&String::from_utf8_lossy(e), syms, pass) {
                Some(v) => push_setconst(&mut o, &name, v),
                None => { let msg = format!("bad .equ expression '{}'", String::from_utf8_lossy(e));
                          seterr(&mut o, &msg); return o; }
            }
        }
        return o;
    }
    const DATA: [&[u8]; 8] = [b".str", b".ascii", b".asciz", b".quad", b".xword", b".word", b".hword", b".byte"];
    if DATA.iter().any(|d| *d == mn) {
        // 无名形 (label: .byte 104,105 / .asciz "hi"): 首字节为
        // 数值/字符串时不吞作名字, 数据照常入镜像 (tester U1)
        let unnamed = matches!(rest.first(), Some(b'"') | Some(b'0'..=b'9')
                               | Some(b'-') | Some(b'#'));
        let (name, e): (Vec<u8>, &[u8]) = if unnamed {
            (Vec::new(), rest)
        } else {
            let mut q = 0;
            while q < rest.len() && !is_space(rest[q]) { q += 1; }
            if q >= 80 || q == 0 {
                let msg = format!("{}: need name", String::from_utf8_lossy(mn));
                seterr(&mut o, &msg); return o;
            }
            (trim(&rest[..q]).to_vec(), skipws(&rest[q..]))
        };
        if pass == 1 && !name.is_empty() {
            if has_sym(syms, &name) { seterr(&mut o, "duplicate symbol"); return o; }
            push_label(&mut o, &name, pos);
        }
        if mn == b".str" || mn == b".ascii" || mn == b".asciz" {
            let mut tmp: Vec<u8> = Vec::new();
            let mut j = 0;
            if e.first() != Some(&b'"') {
                let msg = format!("{}: expected \"string\"", String::from_utf8_lossy(mn));
                seterr(&mut o, &msg); return o;
            }
            j += 1;
            while j < e.len() && e[j] != b'"' && tmp.len() + 1 < 1024 {
                let mut ch = e[j]; j += 1;
                if ch == b'\\' && j < e.len() {
                    let c2 = e[j]; j += 1;
                    ch = match c2 { b'n' => b'\n', b't' => b'\t', b'r' => b'\r', b'0' => 0, _ => c2 };
                }
                tmp.push(ch);
            }
            tmp.push(0);   // C 字符串以 NUL 结尾
            if pass == 1 && !name.is_empty() {
                let mut ln = name.clone(); ln.extend_from_slice(b"_len");
                push_const(&mut o, &ln, tmp.len() as u64 - 1);
            }
            push_bytes(&mut o, &tmp);
            return o;
        }
        // 数值列表: strtok(e, ",")
        let list = String::from_utf8_lossy(e);
        for t in list.split(',') {
            let t = t.trim_matches(|c: char| " \t\n\r".contains(c));
            if t.is_empty() { continue; }
            let v = match parse_expr(t, syms, pass) {
                Some(x) => x, None => {
                    let msg = format!("{}: bad value '{}'", String::from_utf8_lossy(mn), t);
                    seterr(&mut o, &msg); return o;
                }
            };
            let bytes: Vec<u8> = if mn == b".quad" || mn == b".xword" { (0..8).map(|i| (v >> (8*i)) as u8).collect() }
                else if mn == b".word" { vec![v as u8, (v>>8) as u8, (v>>16) as u8, (v>>24) as u8] }
                else if mn == b".hword" { vec![v as u8, (v>>8) as u8] }
                else { vec![v as u8] };
            if !push_bytes(&mut o, &bytes) { return o; }
        }
        return o;
    }

    // 交给 C 的 asm_instruction
    cstr(mn, &mut o.mn);
    cstr(rest, &mut o.rest);
    o.has_instr = 1;
    o
}

/// C ABI: 行级前端解析。
/// # Safety
/// text 为 NUL 结尾 C 字符串; sym_names 指向 nsym 个 NUL 结尾字符串指针;
/// sym_vals 指向 nsym 个 u64; out 指向单个 UkRsLineOut。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_asm_line(
    text: *const c_char, pos: u32, pass: i32,
    sym_names: *const *const c_char, sym_vals: *const u64, nsym: usize,
    out: *mut UkRsLineOut,
) -> c_int {
    catch_unwind(|| {
        if text.is_null() || out.is_null() { return -1; }
        let s = match CStr::from_ptr(text).to_str() { Ok(x) => x, Err(_) => return -1 };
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
        let r = line(s, pos, pass, &syms);
        unsafe { *out = r; }
        0
    }).unwrap_or(-1)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn label_and_comment() {
        let o = line("loop:  add x0, x0, #1  // hi", 8, 1, &[]);
        assert_eq!(o.nlabels, 1); assert_eq!(o.label_addrs[0], 8);
        assert_eq!(o.has_instr, 1);
    }
    #[test]
    fn str_data() {
        let o = line(".str msg \"a\\nb\"", 0, 1, &[]);
        assert_eq!(o.nbytes, 4); assert_eq!(&o.bytes[..4], &[b'a', b'\n', b'b', 0]);
        assert_eq!(o.nconsts, 1);
    }
    #[test]
    fn align() {
        let o = line(".align 8", 5, 2, &[]);
        assert_eq!(o.pad, 3);
    }
}
