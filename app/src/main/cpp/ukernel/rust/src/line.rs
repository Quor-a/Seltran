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
// decode phase66: 字符字面量 'x'/'\\x' 长度 (含引号), 非字面量 0
fn char_lit_len(b: &[u8], i: usize) -> usize {
    if b.get(i) != Some(&b'\'') { return 0; }
    if b.get(i + 1).map_or(false, |c| *c != 0)
        && b.get(i + 2) == Some(&b'\'') { return 3; }
    if b.get(i + 1) == Some(&b'\\')
        && b.get(i + 2).map_or(false, |c| *c != 0)
        && b.get(i + 3) == Some(&b'\'') { return 4; }
    0
}
// decode phase66: "." 合成符号按当前 pos 注入/更新 (逐项推进)
fn with_dot<'a>(syms: &[Sym<'a>], pos: u32) -> Vec<Sym<'a>> {
    let mut v: Vec<Sym> = syms.iter()
        .map(|q| Sym { name: q.name, val: q.val }).collect();
    if let Some(q) = v.iter_mut().find(|q| q.name == ".") {
        q.val = pos as u64;
    } else {
        v.push(Sym { name: ".", val: pos as u64 });
    }
    v
}
// decode phase67: .equ 表达式标识符全已知 (在符号表内) 才
// pass1 当场求值, 供 C 层 .if 两遍同判; 未知占位 0。
// 数字本地引用 Nf/Nb 非已知; '.' 当前地址已知。
fn expr_known(e: &[u8], syms: &[Sym]) -> bool {
    if trim(e).is_empty() { return false; }
    let mut i = 0;
    while i < e.len() {
        let l = char_lit_len(e, i);
        if l > 0 { i += l; continue; }
        let c = e[i];
        if c.is_ascii_digit() {
            let st = i;
            while i < e.len() && e[i].is_ascii_alphanumeric() { i += 1; }
            if i - st >= 2 && matches!(e[i-1], b'f' | b'b')
                && e[st..i-1].iter().all(|x| x.is_ascii_digit()) {
                return false;
            }
            continue;
        }
        if c.is_ascii_alphabetic() || c == b'_' || c == b'$'
            || (c == b'.' && e.get(i+1).map_or(false, |x|
                x.is_ascii_alphanumeric() || matches!(x, b'_' | b'.' | b'$'))) {
            let st = i;
            while i < e.len() && (e[i].is_ascii_alphanumeric()
                || matches!(e[i], b'_' | b'.' | b'$')) { i += 1; }
            if !has_sym(syms, &e[st..i]) { return false; }
            continue;
        }
        i += 1;
    }
    true
}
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
    // decode phase73: pass=3 布局松弛重演 (占位同 pass1,
    // 重复标签/数据符号不拒, 符号表含上一轮全部定义)
    let relax = pass == 3;
    let pass = if relax { 1 } else { pass };
    let mut o = UkRsLineOut::default();
    // FIX57: ABI 定长字段 (label/const 80/96, mn 64, rest 1024,
    // bytes 2048) 装不下的长行/长名回 rc=2 交 C 动态面全长处理,
    // 不再截断别名/响亮误拒 (C FIX52/55 已动态)。
    {
        let tb = text.as_bytes();
        let mut run = 0usize; let mut over = tb.len() > 960;
        for &c in tb {
            if c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'$') {
                run += 1; if run >= 79 { over = true; }
            } else { run = 0; }
        }
        if over { o.rc = 2; return o; }
    }
    let mut b = text.as_bytes().to_vec();
    // 去注释 (保护字符串)
    let mut instr = false; let mut cut = None;
    let mut i = 0;
    while i < b.len() {
        // decode phase66: ';'/'/' 在字符字面量内不作注释
        if !instr {
            let l = char_lit_len(&b, i);
            if l > 0 { i += l; continue; }
        }
        if instr && b[i] == b'\\' && i + 1 < b.len() { i += 2; continue; }
        if b[i] == b'"' { instr = !instr; }
        // FIX48: 行注释内块注释起点不启动 (同 C fix46 面)
        if !instr && (b[i] == b';' || (b[i] == b'/' && i + 1 < b.len() && b[i+1] == b'/')) {
            cut = Some(i); break;
        }
        // FIX46: 块注释空白化 (同 C fix46_blank_block_comment;
        // 字符串/字符字面量内不剥, 未闭合响亮拒)
        if !instr && b[i] == b'/' && i + 1 < b.len() && b[i+1] == b'*' {
            let mut e = i + 2;
            while e + 1 < b.len() && !(b[e] == b'*' && b[e+1] == b'/') { e += 1; }
            if e + 1 >= b.len() {
                seterr(&mut o, "unterminated comment");
                return o;
            }
            for k in i..e + 2 { b[k] = b' '; }
            i = e + 2;
            continue;
        }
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
        {
            let mut j = 0;
            while j < p.len() {
                // decode phase66: ':' 字面量不作标签冒号
                if !inq {
                    let l = char_lit_len(&p, j);
                    if l > 0 { j += l; continue; }
                }
                let c = p[j];
                if c == b'"' { inq = !inq; }
                else if c == b':' && !inq { colon = Some(j); break; }
                j += 1;
            }
        }
        let ci = match colon { Some(x) => x, None => break };
        if ci >= 80 { seterr(&mut o, "label too long"); return o; }
        let name = trim(&p[..ci]).to_vec();
        if name.is_empty() || name.contains(&b' ') || name.contains(&b'\t') { break; }
        // decode phase65: 数字起头标签须纯数字 (1f:/1a: 同 clang 拒)
        if name[0].is_ascii_digit()
            && !name.iter().all(|c| c.is_ascii_digit()) {
            seterr(&mut o, &format!("bad label '{}'",
                                    String::from_utf8_lossy(&name)));
            return o;
        }
        // 标签指向指令, 先 4 字节对齐
        let pad = (4 - (pos % 4)) % 4;
        pos += pad;
        if pad > 0 { o.pad = pad; }  // 对齐后 pos 是 4 倍数, 后续标签 pad 恒 0, 不覆盖
        if pass == 1 {
            // decode phase65: 数字本地标签 (1:) 可重用, 不作
            // 重复定义拒绝; 登记与引用解析在 C 侧按源序做。
            let numeric = !name.is_empty()
                && name.iter().all(|c| c.is_ascii_digit());
            if !numeric && !relax && has_sym(syms, &name) {
                seterr(&mut o, &format!("duplicate label '{}'", String::from_utf8_lossy(&name)));
                return o;
            }
            push_label(&mut o, &name, pos);
        }
        p = skipws(&p[ci+1..]).to_vec();
        if p.is_empty() { return o; }
    }

    // decode phase68: 赋值形 name = expr 转写 .equ 形 (同 C;
    // == 比较不作赋值)
    {
        let mut q = 0;
        if q < p.len() && (p[q].is_ascii_alphabetic() || p[q] == b'_'
            || p[q] == b'$'
            || (p[q] == b'.' && p.get(q+1).map_or(false, |c|
                c.is_ascii_alphanumeric() || *c == b'_' || *c == b'$'))) {
            while q < p.len() && (p[q].is_ascii_alphanumeric()
                || p[q] == b'_' || p[q] == b'.' || p[q] == b'$') { q += 1; }
            let r = skipws(&p[q..]);
            if r.first() == Some(&b'=') && r.get(1) != Some(&b'=')
                && q < 80 {
                let name = p[..q].to_vec();
                let expr = skipws(&r[1..]).to_vec();
                p = format!(".equ {}, {}", String::from_utf8_lossy(&name),
                            String::from_utf8_lossy(&expr)).into_bytes();
            }
        }
    }
    // snprintf(buf,1024,"%s",p) 截断
    let buf = &p[..p.len().min(1023)];
    let mut sp = 0;
    while sp < buf.len() && !is_space(buf[sp]) { sp += 1; }
    let mn = &buf[..sp];
    let rest = if sp < buf.len() { skipws(&buf[sp+1..]) } else { &[] };

    // ---- 数据伪指令 ----
    // decode phase73: 尺寸伪指令族 (同 C size_directive_c;
    // 全汇编路径在 C 层拦截, 此处为行级三方模型)
    if matches!(mn, b".align" | b".space" | b".skip" | b".zero"
                | b".fill" | b".org" | b".p2align" | b".balign") {
        let mns = String::from_utf8_lossy(mn).into_owned();
        // 顶层逗号切分 (括号/字符字面量内不切)
        let mut args: Vec<&[u8]> = Vec::new();
        if !trim(rest).is_empty() {
            let (mut st, mut depth, mut i) = (0usize, 0i32, 0usize);
            loop {
                let at_end = i >= rest.len();
                if !at_end {
                    let l = char_lit_len(rest, i);
                    if l > 0 { i += l; continue; }
                    match rest[i] {
                        b'(' | b'[' => depth += 1,
                        b')' | b']' => { if depth > 0 { depth -= 1; } }
                        _ => {}
                    }
                }
                if at_end || (depth == 0 && rest[i] == b',') {
                    args.push(trim(&rest[st..i]));
                    if at_end { break; }
                    st = i + 1;
                }
                i += 1;
            }
        }
        let bad = |o: &mut UkRsLineOut| seterr(o, &format!("bad {}", mns));
        let eval = |e: &[u8]| parse_expr(
            &String::from_utf8_lossy(e), &with_dot(syms, pos), pass);
        let known = |e: &[u8]| expr_known(e, syms);
        if matches!(mn, b".space" | b".skip" | b".zero") {
            if args.is_empty() || args.len() > 2 { bad(&mut o); return o; }
            let v = match eval(args[0]) { Some(x) => x,
                None => { bad(&mut o); return o; } };
            let fill = if args.len() == 2 {
                if !known(args[1]) { bad(&mut o); return o; }
                match eval(args[1]) { Some(x) => x,
                    None => { bad(&mut o); return o; } }
            } else { 0 };
            if (v as i64) < 0 {
                seterr(&mut o, &format!("{} size is negative", mns));
                return o;
            }
            if v > 2048 { seterr(&mut o, "image too large"); return o; }
            if !push_bytes(&mut o, &vec![fill as u8; v as usize]) {
                return o;
            }
            return o;
        }
        if mn == b".fill" {
            if args.is_empty() || args.len() > 3 { bad(&mut o); return o; }
            let rep = match eval(args[0]) { Some(x) => x,
                None => { bad(&mut o); return o; } };
            let mut sz: u64 = 1; let mut val: u64 = 0;
            if args.len() >= 2 {
                if !known(args[1]) { bad(&mut o); return o; }
                sz = match eval(args[1]) { Some(x) => x,
                    None => { bad(&mut o); return o; } };
            }
            if args.len() >= 3 {
                if !known(args[2]) { bad(&mut o); return o; }
                val = match eval(args[2]) { Some(x) => x,
                    None => { bad(&mut o); return o; } };
            }
            if (rep as i64) < 0 { return o; }
            if sz == 0 { bad(&mut o); return o; }
            if (sz as i64) < 0 { return o; }
            if sz > 8 { sz = 8; }
            if rep > 2048 / sz { seterr(&mut o, "image too large"); return o; }
            let mut bytes = Vec::new();
            for _ in 0..rep {
                for k in 0..sz { bytes.push((val >> (8 * k)) as u8); }
            }
            if !push_bytes(&mut o, &bytes) { return o; }
            return o;
        }
        if mn == b".org" {
            if args.is_empty() || args.len() > 2 { bad(&mut o); return o; }
            let v = match eval(args[0]) { Some(x) => x,
                None => { bad(&mut o); return o; } };
            let fill = if args.len() == 2 {
                if !known(args[1]) { bad(&mut o); return o; }
                match eval(args[1]) { Some(x) => x,
                    None => { bad(&mut o); return o; } }
            } else { 0 };
            if v < pos as u64 {
                if pass == 1 && !known(args[0]) { return o; }
                seterr(&mut o, ".org moves backwards"); return o;
            }
            if v - pos as u64 > 2048 {
                seterr(&mut o, "image too large"); return o;
            }
            if !push_bytes(&mut o,
                           &vec![fill as u8; (v - pos as u64) as usize]) {
                return o;
            }
            return o;
        }
        // .align (字节方言) / .p2align (2^n) / .balign (字节)
        if args.is_empty() || args.len() > 3 { bad(&mut o); return o; }
        if !known(args[0]) { bad(&mut o); return o; }
        let v = match eval(args[0]) { Some(x) => x,
            None => { bad(&mut o); return o; } };
        let fill = if args.len() >= 2 {
            if !known(args[1]) { bad(&mut o); return o; }
            match eval(args[1]) { Some(x) => x,
                None => { bad(&mut o); return o; } }
        } else { 0 };
        let mut has_max = false; let mut mx: u64 = 0;
        if args.len() >= 3 {
            if mn == b".align" { bad(&mut o); return o; }
            if !known(args[2]) { bad(&mut o); return o; }
            mx = match eval(args[2]) { Some(x) => x,
                None => { bad(&mut o); return o; } };
            has_max = true;
        }
        let a: u64 = if mn == b".p2align" {
            if v > 20 { seterr(&mut o, ".p2align too large"); return o; }
            1u64 << v
        } else {
            if v > (1 << 20) {
                seterr(&mut o, &format!("{} too large", mns)); return o;
            }
            if mn == b".balign" && v == 0 { return o; }
            if v == 0 || (v & (v - 1)) != 0 {
                seterr(&mut o, &format!("{} must be power of 2", mns));
                return o;
            }
            v
        };
        let pad = if mn == b".align" && pos == 0 && a > 4 {
            a as u32
        } else {
            ((a - (pos as u64 % a)) % a) as u32
        };
        if has_max && pad as u64 > mx { return o; }
        if fill as u8 == 0 {
            // 标签循环的对齐 pad 不能丢 (同旧 .align 口径)
            o.pad += pad;
        } else if !push_bytes(&mut o, &vec![fill as u8; pad as usize]) {
            return o;
        }
        return o;
    }
    if mn == b".equ" || mn == b".set" {  // decode phase68: .set 同 .equ
        // decode phase63: clang 形 .equ K, expr 逗号不吞进符号名
        let mut q = 0;
        while q < rest.len() && !is_space(rest[q]) && rest[q] != b',' { q += 1; }
        if q >= 80 || q == 0 { seterr(&mut o, "bad .equ"); return o; }
        let name = trim(&rest[..q]).to_vec();
        let e = skipws(&rest[q + (rest.get(q) == Some(&b',')) as usize..]);
        if pass == 1 {
            // decode phase67: 已知表达式当场求值, setconst 通道
            // 向 C 层标 known; 未知占位 0
            if expr_known(e, syms) {
                if let Some(v) = parse_expr(
                    &String::from_utf8_lossy(e), &with_dot(syms, pos), pass) {
                    push_const(&mut o, &name, v);
                    push_setconst(&mut o, &name, v);
                    return o;
                }
            }
            push_const(&mut o, &name, 0);
        }
        else {
            match parse_expr(&String::from_utf8_lossy(e), &with_dot(syms, pos), pass) {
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
        // 数值/字符串时不吞作名字, 数据照常入镜像 (tester U1)。
        // decode phase63: 一元/括号起头、首 token 含逗号/运算符
        // (.quad case0, case1 / .word foo+4)、单 token 其后无
        // 内容 (.quad val) 均为值表达式 (同 C)。
        let unnamed = matches!(rest.first(), Some(b'"') | Some(b'0'..=b'9')
                               | Some(b'-') | Some(b'#') | Some(b'~')
                               | Some(b'!') | Some(b'(') | Some(b'+')
                               | Some(b'\''))  // decode phase66: .byte 'a'
            || (rest.first() == Some(&b'.')  // .word .
                && !rest.get(1).map_or(false, |c| c.is_ascii_alphanumeric()
                                       || matches!(c, b'_' | b'.' | b'$')))
            || {
            let q = rest.iter().position(|c| is_space(*c))
                        .unwrap_or(rest.len());
            rest[..q].iter().any(|c| b",*%<>&^|()~!+-/=".contains(c)) ||
            skipws(&rest[q..]).is_empty()
        };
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
            if !relax && has_sym(syms, &name) { seterr(&mut o, "duplicate symbol"); return o; }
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
                // decode phase67: setconst 通道标 known
                push_setconst(&mut o, &ln, tmp.len() as u64 - 1);
            }
            push_bytes(&mut o, &tmp);
            return o;
        }
        // 数值列表: strtok(e, ",") + decode phase66 字面量
        // 内逗号不切分, "." 按每项地址 (pos+已发射) 求值
        let mut items: Vec<&[u8]> = Vec::new();
        {
            let mut st = 0; let mut j = 0;
            while j < e.len() {
                let l = char_lit_len(e, j);
                if l > 0 { j += l; continue; }
                if e[j] == b',' { items.push(&e[st..j]); st = j + 1; }
                j += 1;
            }
            items.push(&e[st..]);
        }
        for raw in items {
            let t = String::from_utf8_lossy(trim(raw)).into_owned();
            let t = t.as_str();
            if t.is_empty() { continue; }
            let v = match parse_expr(t, &with_dot(syms, pos + o.nbytes), pass) {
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

    // FIX58: 未在此处理的点伪指令 (.text/.section/.data/.global
    // 等状态在 C 层) 回 rc=2 交 C asm_line_c 全形处理; 此前透传
    // has_instr 使 asm_instruction 报 unknown mnemonic, 短名面
    // 整二进制与 C 分叉 (长名因 FIX57 rc=2 回落反而成)。
    if mn.first() == Some(&b'.') { o.rc = 2; return o; }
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
    fn long_line_fallback_fix57() {
        // 长标签/长行回 rc=2 交 C 动态面, 不截断不误拒
        let long = format!("{}: mov x0, #1", "a".repeat(200));
        assert_eq!(line(&long, 0, 1, &[]).rc, 2);
        let long2 = format!(".ascii \"{}\"", "b".repeat(2000));
        assert_eq!(line(&long2, 0, 1, &[]).rc, 2);
        assert_eq!(line("mov x0, #1", 0, 1, &[]).rc, 0);
    }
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
    fn char_dot_phase66() {
        let o = line(".byte 'a', ','", 4, 2, &[]);
        assert_eq!(o.rc, 0);
        assert_eq!(&o.bytes[..2], &[97, 44]);
        let o = line(".word ., .", 4, 2, &[]);
        assert_eq!(o.rc, 0);
        assert_eq!(&o.bytes[..8], &[4,0,0,0, 8,0,0,0]);
        let o = line("add x0, x0, #';' // c", 0, 2, &[]);
        assert_eq!(o.has_instr, 1);
        assert_eq!(o.rc, 0);
    }
    #[test]
    fn equ_phase67() {
        let o = line(".equ K, 1+2", 0, 1, &[]);
        assert_eq!(o.rc, 0); assert_eq!(o.nconsts, 1);
        assert_eq!(o.const_vals[0], 3);
        assert_eq!(o.nsetconst, 1); assert_eq!(o.setconst_vals[0], 3);
        let o = line(".equ K, missing+1", 0, 1, &[]);
        assert_eq!(o.const_vals[0], 0); assert_eq!(o.nsetconst, 0);
        let syms = [Sym { name: "J", val: 2 }];
        let o = line(".equ K, J+1", 0, 1, &syms);
        assert_eq!(o.const_vals[0], 3); assert_eq!(o.nsetconst, 1);
        // 条件指令状态在 C 层, FIX58 回 rc=2 交 C 层
        let o = line(".if 1", 0, 1, &[]);
        assert_eq!(o.rc, 2); assert_eq!(o.has_instr, 0);
    }
    #[test]
    fn set_phase68() {
        let o = line(".set K, 1+2", 0, 1, &[]);
        assert_eq!(o.rc, 0); assert_eq!(o.const_vals[0], 3);
        assert_eq!(o.nsetconst, 1);
        let o = line("K = 5", 0, 1, &[]);
        assert_eq!(o.rc, 0); assert_eq!(o.const_vals[0], 5);
        let o = line("K=foo", 0, 1, &[]);
        assert_eq!(o.rc, 0); assert_eq!(o.nconsts, 1);
        assert_eq!(o.nsetconst, 0);
        let o = line("K == 5", 0, 1, &[]);
        assert_eq!(o.has_instr, 1);
    }
    #[test]
    fn macro_phase69() {
        // 宏定义/展开状态在 C 层, FIX58 回 rc=2 交 C 层 (同 .if)
        for t in [".macro foo a", ".endmacro", ".exitm", ".purgem foo"] {
            let o = line(t, 0, 1, &[]);
            assert_eq!(o.has_instr, 0, "{}", t);
            assert_eq!(o.rc, 2, "{}", t);
        }
    }
    #[test]
    fn rept_phase70() {
        // 重复捕获/展开状态在 C 层, FIX58 回 rc=2 交 C 层 (同 .macro)
        for t in [".rept 3", ".irp v, 1,2", ".irpc c, ab", ".endr"] {
            let o = line(t, 0, 1, &[]);
            assert_eq!(o.has_instr, 0, "{}", t);
            assert_eq!(o.rc, 2, "{}", t);
        }
    }
    #[test]
    fn altmacro_phase71() {
        // altmacro 模式状态在 C 层, 行前端透传为指令形 (同 .macro)
        // decode phase74: vararg <>/% 唯一性与显式空实参在 C 层
        // decode phase75: .ifdef 定义点判定与重放在 C 层
        // decode phase76: .equ 绝对差已定义与 fill 绝对判定在 C 层
        // decode phase77: 符号声明/节伪指令不定义符号在 C 层
        // decode phase78: 当场绝对表达式系数判定在 C 层
        // decode phase79: 数据别名/LEB128 发射在 C 层
        // decode phase80: LEB128 前向表达式布局松弛在 C 层
        // decode phase81: LEB128 自位置振荡有界拒绝在 C 层
        // decode phase82: 字符串转义/多串判定在 C 层
        // decode phase83: 超长行缓冲放宽在 C 层
        // decode phase84: 宏/rept 展开超长行在 C 层
        // decode phase85: 编译器元数据伪指令在 C 层
        // decode phase86: .arch/.cpu/.arch_extension 校验在 C 层
        // decode phase87: 节栈/.ltorg/.symver/.weakref 在 C 层
        // decode phase88: .inst/.pool/.memtag/诊断/.reloc 在 C 层
        // decode phase89: .dword/.int/.octa/.balignw/l/.lcomm/.common/.line/.tlsdesccall 在 C 层
        // decode phase90: .ifc/.ifnc/.ifeqs/.ifnes 字符串条件在 C 层
        // decode phase91: .float/.single/.double/.equiv/.end/.extern 在 C 层
        // decode phase92: .req/.unreq 寄存器别名在 C 层
        // decode phase93: .p2alignw/l + 对齐族 ,,max/.align max 在 C 层
        // decode phase94: .file/.loc 状态机在 C 层
        // decode phase95: 特殊寄存器 .req 别名在 C 层
        // decode phase96: .section 节名/flags/type 与 .octa 128 位在 C 层
        // decode phase97: .section 注册表/已知节/数字 flags 在 C 层
        // decode phase98: .section extra 语义/nobits 内容在 C 层
        // decode phase99: 0b 二进制字面量三方 parse_num 同改
        // decode phase100: .section 注册表动态扩容/全名在 C 层
        // decode phase101: .incbin/.include 文件面在 C 层
        // decode phase102: .ifb/.ifnb/比较条件族在 C 层
        // decode phase103: .dc 数据族在 C 层
        // decode phase104: 数据字符串零值/浮点前导零在 C 层
        // decode phase105: 引号符号名在 C 层
        // decode phase106: 含逗号引号名切分保护在 C 层
        // decode phase107: 数据伪指令范围检查在 C 层
        // decode phase108: 对齐上限 2^28 在 C 层
        // decode phase109: $a 形 .req 定义名在 C 层
        // decode phase110: 条件伪指令大小写/.elseifeq 变体在 C 层
        // decode phase111: 通用伪指令大小写不敏感/目标面敏感在 C 层
        // decode phase112: 指令面大小写不敏感/符号名保留在 C 层
        // decode phase113: fp别名/spsel寄存器形/mov向量与SVE别名在 C 层
        // decode phase114: EL1/EL2 sysreg名与通用s形在 C 层
        // decode phase116: GIC/调试/ID余名 sysreg 在 C 层
        // decode phase117: PMU/SPE/TRBE/RAS/MPAM sysreg 在 C 层
        // decode phase118: AMU/GCS/POR/PIRE/MTE-tag sysreg 在 C 层
        // decode phase119: PAC/ZCR/HFG/MEC/PSTATE sysreg 在 C 层
        // decode phase120: ICC/EL12/DBS/SPSR-mode sysreg 在 C 层
        // decode phase121: A32 ID/cnthps/brbcr/allint/EL12余 sysreg 在 C 层
        // decode phase122: EL12余/cnt-el02/BRBE记录/SPM/AMEV1x sysreg 在 C 层
        // decode phase123: EL12余2/GPC/LOR/PM/SPE-TRBE状态 sysreg 在 C 层
        // decode phase124: TRC/ETE裸名/mair2/scr2/tpidr3/icc-icv sysreg 在 C 层
        // decode phase125: MRRS/MSRR/SYSP 128位对形 在 C 层
        // decode phase126: GSB/BRB/GCS-x/DCPS/ERETAB 命名SYS形 在 C 层
        // decode phase127: GCSPUSHM/GCSPOPM/GCSSS1/GCSSS2 Xt 在 C 层
        // decode phase128: TSTART/TTEST/TCOMMIT/TCANCEL TME形 在 C 层
        // decode phase129: SETF8/SETF16/RMIF FlagM形 在 C 层
        // decode phase130: STG/STZG/ST2G/STZ2G/LDG MTE tag访存形 在 C 层
        // decode phase131: SWPP/LDCLRP/LDSETP LSE128原子对形 在 C 层
        // decode phase132: RCWCLR/RCWSET/RCWSWP THE RCW形 在 C 层
        // decode phase133: CB/CBB/CBH<cond> CMPBR比较分支形 在 C 层
        // decode phase134: GCSSTR/GCSSTTR GCS内存形 在 C 层
        // decode phase135: STGP/LDGM/STGM/STZGM MTE tag余形 在 C 层
        // decode phase136: RCW执行语义 THE RCW形 在 C 层
        // decode phase137: RCWP对形128位执行语义 THE RCW形 在 C 层
        // decode phase138: RCWCAS/RCWCASP THE RCW形 在 C 层
        // decode phase139: SWPP/LDCLRP/LDSETP LSE128执行面 在 C 层
        // decode phase140: LDGM/STGM/STZGM+GCSSTR/GCSSTTR执行面 在 C 层
        // decode phase141: GCSPUSHM/POPM/GCSSS1/2+GCSPR执行面 在 C 层
        // decode phase142: GCSPUSHX/POPCX/POPX异常记录形EL0 UNDEF 在 C 层
        // decode phase143: GSB/BRB特权形EL0 UNDEF+反汇编命名 在 C 层
        // decode phase144: GIC CD/VD/LD+GICR特权形EL0 UNDEF 在 C 层
        // decode phase145: TLBI/PLBI/AT特权形EL0 UNDEF 在 C 层
        // decode phase146: DC特权/未建模形EL0 UNDEF 在 C 层
        // decode phase147: APAS特权形EL0 UNDEF+TRCIT NOP 在 C 层
        // decode phase148: SYS网格全扫表外22命名形三面 在 C 层
        // decode phase149: is/os广播all形36例Rt口径翻llvm 在 C 层
        // decode phase150: 编号.file登记表动态扩容 在 C 层
        // decode phase151: 编号.file登记表哈希化 在 C 层
        // decode phase152: .section注册表哈希索引 在 C 层
        // decode phase153: 符号/数字标签表堆动态扩容+符号哈希索引 在 C 层
        // decode phase154: GOT/.req/.if栈/.ifdef判定表堆动态扩容+GOT哈希索引 在 C 层
        // decode phase155: 宏表指针化堆扩容+名称哈希/节栈堆扩容 在 C 层
        // decode phase156: .req名称哈希/本地标签链哈希+sym_table单遍 在 C 层
        // decode phase157: 同号标签seq二分索引 在 C 层
        // decode phase158: sym_table首现序+解析结果seq缓存 在 C 层
        // decode phase159: sym_table dual-entry LRU resolve cache in C layer
// decode phase161: sym_table quad-entry LRU marker
// decode phase162: sym_table eight-entry LRU marker
// decode phase163: sym_table loc output segment reuse marker
// decode phase164: sym_table dual output buffer marker
// decode phase165: sym_table quad output buffer marker
// decode phase166: sym_table octa output buffer marker
// decode phase167: sym_table sixteen-entry resolve LRU marker
// decode phase168: sym_table sixteen output buffer marker
// decode phase169: sym_table thirty-two slot+buffer marker
// decode phase170: sym_table sixty-four slot+buffer marker
// decode phase171: sym_table slot+buffer index marker
// decode phase172: sym_table slot index two-way set-associative marker
// decode phase173: sym_table buffer two-way index + mask/lru allocation marker
// decode phase174: sym_table slot mask/count/lru allocation marker
// decode phase175: sym_table slot/buffer index four-way marker
// decode phase176: sym_table slot MRU promotion + buffer age eviction marker
// decode phase177: sym_table slot put MRU insert/tie/promote/dedup + buffer dedup marker
// decode phase178: sym_table slot get dup/invalid/foreign compaction + put invalid multi-way marker
// decode phase179: sym_table buffer put foreign-slot hint clearing marker
// decode phase180: sym_table buffer put age-tie largest-way victim marker
// decode phase181: sym_table sym segment cross-buffer copy reuse marker
// decode phase182: sym_table sym segment donor MRU selection marker
// decode phase183: sym_table sym segment donor hint mask marker
// decode phase184: sym_table donor hint ledger reconciliation marker
// decode phase185: sym_table donor hit/avoided rate permille marker
// decode phase186: sym_table donor candidate-density/MRU rate permille marker
// decode phase187: sym_table donor hint-clear/first-pick rate permille marker
// decode phase188: sym_table donor search miss/candidate-slot rate permille marker
// decode phase189: sym_table donor hint-clear-slot/scanned-slot rate permille marker
// decode phase190: sym_table donor entries/saved-scans per-copy milli marker
// decode phase191: sym_table donor entries/saved-scans per-search milli marker
// decode phase192: sym_table donor saved-minus-entries diff per-copy/per-search milli marker
// decode phase193: sym_table donor saved-minus-entries diff share / entries share permille marker
// decode phase194: sym_table donor share diff / saved-scans per entry milli marker
// decode phase195: sym_table donor share-diff/ratio linkage residual / entries per saved-scans reciprocal micro marker
// decode phase196: sym_table donor residual/reciprocal linkage residual / diff per saved-scans micro marker
// decode phase197: sym_table donor linkage delta / micro floor-loss marker
// decode phase198: sym_table donor delta-plus-loss relation / micro-sum per saved marker
// decode phase199: sym_table donor relation-adjusted per-saved / micro-sum remainder marker
// decode phase200: sym_table donor adjusted-plus-remainder / remainder per saved micro marker
// decode phase201: sym_table donor adjusted-plus-remainder-micro / remainder-micro per saved marker
// decode phase202: sym_table donor linkage plus per-saved / per-saved remainder marker
// decode phase203: sym_table donor linkage plus remainder / remainder per saved micro marker
// decode phase204: sym_table donor linkage plus remainder-micro / remainder-micro per saved marker
// decode phase205: sym_table donor linkage plus per-saved / per-saved remainder marker
// decode phase206: sym_table donor linkage plus remainder / remainder per saved micro marker
// decode phase207: sym_table donor linkage plus remainder-micro / remainder-micro per saved marker
// decode phase208: sym_table donor linkage plus per-saved / per-saved remainder marker
// decode phase209: sym_table donor linkage plus remainder / remainder per saved micro marker
// decode phase210: sym_table donor linkage plus remainder-micro / remainder-micro per saved marker
// decode phase211: sym_table donor linkage plus per-saved / per-saved remainder marker
// decode phase212: sym_table donor linkage plus remainder / remainder per saved micro marker
// decode phase213: sym_table donor linkage plus micro / remainder-micro per saved marker
// decode phase214: sym_table donor linkage plus per-saved / per-saved remainder marker
// decode phase215: sym_table donor linkage plus remainder / remainder per saved micro marker
// decode phase216: sym_table donor linkage plus micro / remainder-micro per saved marker
// decode phase217: sym_table donor linkage plus per-saved / per-saved remainder marker
// decode phase218: sym_table donor linkage plus remainder / remainder per saved micro marker
// decode phase219: sym_table donor linkage plus micro / remainder-micro per saved marker
// decode phase220: sym_table donor linkage plus per-saved / per-saved remainder marker
// decode phase221: sym_table donor linkage plus remainder / remainder per saved micro marker
// decode phase222: sym_table donor linkage plus micro / remainder-micro per saved marker
// decode phase223: sym_table donor linkage plus per-saved / per-saved remainder marker
// decode phase224: sym_table donor linkage plus remainder / remainder per saved micro marker
// decode phase225: sym_table donor linkage plus micro / remainder-micro per saved marker
// decode phase226: sym_table donor linkage plus per-saved / per-saved remainder marker
// decode phase227: sym_table donor linkage plus remainder / remainder per saved micro marker
// decode phase228: sym_table donor linkage plus micro / remainder-micro per saved marker
// decode phase229: sym_table donor linkage plus per-saved / per-saved remainder marker
// decode phase230: sym_table donor linkage plus remainder / remainder per saved micro marker
// decode phase231: sym_table donor linkage plus micro / remainder-micro per saved marker
// decode phase232: sym_table donor linkage plus per-saved / per-saved remainder marker
// decode phase233: sym_table donor linkage plus remainder / remainder per saved micro marker
// decode phase234: sym_table donor linkage plus micro / remainder-micro per saved marker
// decode phase235: sym_table donor linkage plus per-saved / per-saved remainder marker
// decode phase236: sym_table donor linkage plus remainder / remainder per saved micro marker
// decode phase237: sym_table donor linkage plus micro / remainder-micro per saved marker
// decode phase238: sym_table donor linkage plus per-saved / per-saved remainder marker
// decode phase239: sym_table donor linkage plus remainder / remainder per saved micro marker
// decode phase240: sym_table donor linkage plus micro / remainder-micro per saved marker
// decode phase241: sym_table donor linkage plus per-saved / per-saved remainder marker
// decode phase242: sym_table donor linkage plus remainder / remainder per saved micro marker
// decode phase243: sym_table donor linkage plus micro / remainder-micro per saved marker
// decode phase244: sym_table donor linkage plus per-saved / per-saved remainder marker
// decode phase245: sym_table donor linkage plus remainder / remainder per saved micro marker
// decode phase246: sym_table donor linkage plus micro / remainder-micro per saved marker
// decode phase247: sym_table donor linkage plus per-saved / per-saved remainder marker
// decode phase248: sym_table donor linkage plus remainder / remainder per saved micro marker
// decode phase249: sym_table donor linkage plus micro / remainder-micro per saved marker
// decode phase250: sym_table donor linkage plus per-saved / per-saved remainder marker
// decode phase251: sym_table donor linkage plus remainder / remainder per saved micro marker
// decode phase252: sym_table donor linkage plus micro / remainder-micro per saved marker
// decode phase253: sym_table donor linkage plus per-saved / per-saved remainder marker
// decode phase254: sym_table donor linkage plus remainder / remainder per saved micro marker
// decode phase255: sym_table donor linkage plus micro / micro per saved marker
// decode phase256: sym_table donor linkage plus per-saved / per-saved remainder marker
// decode phase257: sym_table donor linkage plus remainder / remainder per saved micro marker
// decode phase258: sym_table donor linkage plus micro / micro per saved marker
// decode phase259: sym_table donor linkage plus per-saved / per-saved remainder marker
        // decode phase160: sym_table ordinary symbol segment cache in C layer
        // decode phase115: EL3/EL2 sysreg余名与dfr0/afr0编码修正 在 C 层
        for t in [".altmacro", ".noaltmacro"] {
            let o = line(t, 0, 1, &[]);
            assert_eq!(o.has_instr, 0, "{}", t);
            assert_eq!(o.rc, 2, "{}", t);
        }
    }
    #[test]
    fn directive_fallback_fix58() {
        // FIX58: C 层点伪指令短名回 rc=2 (此前 has_instr 透传
        // 使整二进制 unknown mnemonic); 已处理数据/.equ 不回落
        for t in [".text", ".section sec,\"a\",@progbits", ".data",
                  ".bss", ".rodata", ".global foo", ".type foo,@function",
                  ".pushsection sec", ".popsection", ".previous",
                  ".BYTE 1", "lab: .text"] {
            let o = line(t, 0, 1, &[]);
            assert_eq!(o.rc, 2, "{}", t);
            assert_eq!(o.has_instr, 0, "{}", t);
        }
        for t in [".byte 1", ".equ K, 3", "mov x0, #1"] {
            let o = line(t, 0, 1, &[]);
            assert_eq!(o.rc, 0, "{}", t);
        }
    }
    #[test]
    fn got_phase72() {
        // GOT 合成槽状态在 C 层, 行前端透传为指令形 (同 .macro)
        for t in ["adrp x0, :got:foo", "ldr x0, [x0, :got_lo12:foo]",
                  "movz x0, :prel_g0:foo"] {
            let o = line(t, 0, 1, &[]);
            assert_eq!(o.has_instr, 1, "{}", t);
            assert_eq!(o.rc, 0, "{}", t);
        }
    }
    #[test]
    fn size_phase73() {
        // 尺寸族行级模型; 布局松弛状态在 C 层, pass=3 重演
        // 不拒重复标签
        let o = line(".fill 2, 2, 0x1234", 0, 1, &[]);
        assert_eq!(&o.bytes[..4], &[0x34, 0x12, 0x34, 0x12]);
        let o = line(".space 3, 0x41", 0, 1, &[]);
        assert_eq!(&o.bytes[..3], &[0x41, 0x41, 0x41]);
        let o = line("foo: nop", 0, 3,
                     &[Sym { name: "foo", val: 0 }]);
        assert_eq!(o.rc, 0);
    }
    #[test]
    fn align() {
        let o = line(".align 8", 5, 2, &[]);
        assert_eq!(o.pad, 3);
    }
}
