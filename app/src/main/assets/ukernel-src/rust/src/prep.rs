//! 阶段 2 第五步: AArch64 汇编器「操作数切分」搬进 Rust。
//!
//! `src/uk_arm64_asm.c` 的 `prep_ops`: 去掉 `[ ]`, 记录 pre/post index,
//! 按逗号 `strtok` 切分并 trim, 上限 MAXTOK=12。纯字符串函数, 输入 rest,
//! 输出 `UkRsPrepOut` (n / pre / post / tok[12][256]); C 侧包装把 tok 指向
//! 静态缓冲, 保持 `asm_instruction` 的调用约定不变。
//!
//! 独立裁判: `tools/rust_prep_diff.py` 用 C 版 `prep_ops_c`、Rust FFI 与
//! 独立 Python 切分模型三份无共享实现逐条对拍。

use std::ffi::{c_char, c_int, CStr};
use std::panic::catch_unwind;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct UkRsPrepOut {
    pub n: c_int,
    pub pre: c_int,
    pub post: c_int,
    pub tok: [[c_char; 2048]; 12],
}

impl Default for UkRsPrepOut {
    fn default() -> Self { unsafe { std::mem::zeroed() } }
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

/// 对齐 C 的 prep_ops (含 strtok 语义: 连续逗号不产生空 token)。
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

// FIX56: 引号符号名内分隔符保护 (同 C skip_quoted_c/decode106):
// \\" 与 \\\\ 转义不闭合; 未闭合回 0 (不保护, 表达式层拒绝)。
fn quoted_len(b: &[u8], i: usize) -> usize {
    if b.get(i) != Some(&b'"') { return 0; }
    let mut j = i + 1;
    while j < b.len() && b[j] != b'"' {
        if b[j] == b'\\' && j + 1 < b.len() { j += 1; }
        j += 1;
    }
    if j < b.len() { j + 1 - i } else { 0 }
}

// FIX56: token 超 2047 不再静默截断别名, 回 None 由 C 侧回落
// prep_ops_c 全长切分 (长名奇偶同 C 面)。
pub(crate) fn prep(rest: &[u8]) -> Option<UkRsPrepOut> {
    let mut o = UkRsPrepOut::default();
    // post: 首个 ']' (字面量外) 之后 skipws, 首字符是 ',' 则置 1
    {
        let mut i = 0;
        while i < rest.len() {
            let l = char_lit_len(rest, i);
            if l > 0 { i += l; continue; }
            let l = quoted_len(rest, i); // FIX56
            if l > 0 { i += l; continue; }
            if rest[i] == b']' {
                let q = skipws(&rest[i+1..]);
                if q.first() == Some(&b',') { o.post = 1; }
                break;
            }
            i += 1;
        }
    }
    // decode phase64: ! 只在 ] 后 (writeback) 抹掉并置 pre,
    // = 只在操作数首 (ldr x0, =foo literal 前缀, 且非 ==)
    // 抹掉; 此前全抹毁表达式 ==/<=/!=/一元 ! (同 C)。
    let mut b: Vec<u8> = Vec::with_capacity(rest.len());
    let mut last: u8 = 0;   // 前一非空白原字符
    let mut i = 0;
    while i < rest.len() {
        // decode phase66: 字面量内 []!/= 不抹除
        let l = char_lit_len(rest, i);
        if l > 0 {
            b.extend_from_slice(&rest[i..i + l]);
            last = b'\'';
            i += l;
            continue;
        }
        let l = quoted_len(rest, i); // FIX56
        if l > 0 {
            b.extend_from_slice(&rest[i..i + l]);
            last = b'"';
            i += l;
            continue;
        }
        let c = rest[i];
        let mut out = c;
        if matches!(c, b'[' | b']') { out = b' '; }
        else if c == b'!' && last == b']' { o.pre = 1; out = b' '; }
        else if c == b'=' && rest.get(i + 1) != Some(&b'=')
                && (last == 0 || last == b',') { out = b' '; }
        b.push(out);
        if !is_space(c) { last = c; }
        i += 1;
    }
    // strtok(b, ","): 跳过前导 ',', 取到下一个 ',' 或结尾, 最多 12 个
    let mut i = 0;
    while i < b.len() && o.n < 12 {
        while i < b.len() && b[i] == b',' { i += 1; }
        if i >= b.len() { break; }
        let st = i;
        while i < b.len() && b[i] != b',' {
            // decode phase66: ',' 字面量内逗号不切分
            let l = char_lit_len(&b, i);
            if l > 0 { i += l; continue; }
            let l = quoted_len(&b, i); // FIX56
            i += if l > 0 { l } else { 1 };
        }
        let t = trim(&b[st..i]);
        let k = o.n as usize;
        if t.len() > 2047 { return None; } // FIX56
        let cp = t.len();
        for j in 0..cp { o.tok[k][j] = t[j] as c_char; }
        o.tok[k][cp] = 0;
        o.n += 1;
        if i < b.len() { i += 1; }
    }
    Some(o)
}

/// C ABI: 操作数切分。
/// # Safety
/// rest 为 NUL 结尾 C 字符串; out 指向单个 UkRsPrepOut。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_asm_prep(
    rest: *const c_char, out: *mut UkRsPrepOut,
) -> c_int {
    catch_unwind(|| {
        if rest.is_null() || out.is_null() { return -1; }
        let s = match CStr::from_ptr(rest).to_bytes() { x => x };
        match prep(s) { Some(o) => { unsafe { *out = o; } 0 } None => -1 } // FIX56
    }).unwrap_or(-1)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn toks(o: &UkRsPrepOut) -> Vec<String> {
        (0..o.n as usize).map(|k| {
            let b: Vec<u8> = o.tok[k].iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
            String::from_utf8(b).unwrap()
        }).collect()
    }
    #[test]
    fn basic() {
        let o = prep(b"x0, [x1, #8], x2").unwrap();
        assert_eq!(o.n, 4); assert_eq!(o.pre, 0); assert_eq!(o.post, 1);
        assert_eq!(toks(&o), vec!["x0","x1","#8","x2"]);
    }
    #[test]
    fn pre_and_limit() {
        let o = prep(b"[x0, #4]!").unwrap();
        assert_eq!(o.pre, 1);
        let o = prep(b"a,b,c,d,e,f,g,h,i,j,k,l,m,n").unwrap();
        assert_eq!(o.n, 12);
    }
    #[test]
    fn expr_phase64() {
        // ==/一元 ! 保留给表达式; ]! writeback 与 =foo 抹掉
        let o = prep(b"x0, x0, #(1==1)").unwrap();
        assert_eq!(o.pre, 0);
        assert_eq!(toks(&o), vec!["x0", "x0", "#(1==1)"]);
        let o = prep(b"x0, #!0").unwrap();
        assert_eq!(o.pre, 0);
        assert_eq!(toks(&o), vec!["x0", "#!0"]);
        let o = prep(b"x0, [x1, #8]!").unwrap();
        assert_eq!(o.pre, 1);
        assert_eq!(toks(&o), vec!["x0", "x1", "#8"]);
        let o = prep(b"x0, =foo").unwrap();
        assert_eq!(toks(&o), vec!["x0", "foo"]);
    }
    #[test]
    fn char_lit_phase66() {
        let o = prep(b"x0, #','").unwrap();
        assert_eq!(toks(&o), vec!["x0", "#','"]);
        let o = prep(b"x0, [x1, #']'], x2").unwrap();
        assert_eq!(o.post, 1);
        assert_eq!(toks(&o), vec!["x0", "x1", "#']'", "x2"]);
        let o = prep(b"x0, #'!'").unwrap();
        assert_eq!(o.pre, 0);
        assert_eq!(toks(&o), vec!["x0", "#'!'"]);
    }
    #[test]
    fn quoted_symbol_fix56() {
        // 名内 ,/]/[ 不作语法 (同 C decode106)
        let o = prep(b"\"lab,x]y\"").unwrap();
        assert_eq!(o.post, 0);
        assert_eq!(toks(&o), vec!["\"lab,x]y\""]);
        let o = prep(b"x0, \"a,b\", x1").unwrap();
        assert_eq!(toks(&o), vec!["x0", "\"a,b\"", "x1"]);
        // 转义引号不闭合; 未闭合不保护 (逗号照切)
        let o = prep(b"\"a\\\"b,c\"").unwrap();
        assert_eq!(toks(&o), vec!["\"a\\\"b,c\""]);
        let o = prep(b"\"a,b").unwrap();
        assert_eq!(toks(&o), vec!["\"a", "b"]);
    }
    #[test]
    fn long_token_fix56() {
        // 2047 恰合; 2048 回 None (C 侧回落全长切分, 不截断别名)
        let ok = vec![b'a'; 2047];
        assert!(prep(&ok).is_some());
        let big = vec![b'a'; 2048];
        assert!(prep(&big).is_none());
        let mut two = b"x0, ".to_vec(); two.extend_from_slice(&big);
        assert!(prep(&two).is_none());
    }
    #[test]
    fn strtok_skip_empty() {
        let o = prep(b"a,,b,,,c,").unwrap();
        assert_eq!(toks(&o), vec!["a","b","c"]);
    }
}
