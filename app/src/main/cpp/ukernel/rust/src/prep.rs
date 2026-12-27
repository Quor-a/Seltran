//! 阶段 2 第五步: AArch64 汇编器「操作数切分」搬进 Rust。
//!
//! `src/uk_arm64_asm.c` 的 `prep_ops`: 去掉 `[ ] ! =`, 记录 pre/post index,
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
pub(crate) fn prep(rest: &[u8]) -> UkRsPrepOut {
    let mut o = UkRsPrepOut::default();
    // post: strchr(rest, ']') 之后 skipws, 首字符是 ',' 则置 1
    if let Some(j) = rest.iter().position(|&c| c == b']') {
        let q = skipws(&rest[j+1..]);
        if q.first() == Some(&b',') { o.post = 1; }
    }
    // pre: strchr(rest, '!')
    if rest.contains(&b'!') { o.pre = 1; }
    // 把 [ ] ! = 全部改成空格
    let b: Vec<u8> = rest.iter().map(|&c| {
        if matches!(c, b'[' | b']' | b'!' | b'=') { b' ' } else { c }
    }).collect();
    // strtok(b, ","): 跳过前导 ',', 取到下一个 ',' 或结尾, 最多 12 个
    let mut i = 0;
    while i < b.len() && o.n < 12 {
        while i < b.len() && b[i] == b',' { i += 1; }
        if i >= b.len() { break; }
        let st = i;
        while i < b.len() && b[i] != b',' { i += 1; }
        let t = trim(&b[st..i]);
        let k = o.n as usize;
        let cp = t.len().min(2047);
        for j in 0..cp { o.tok[k][j] = t[j] as c_char; }
        o.tok[k][cp] = 0;
        o.n += 1;
        if i < b.len() { i += 1; }
    }
    o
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
        unsafe { *out = prep(s); }
        0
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
        let o = prep(b"x0, [x1, #8], x2");
        assert_eq!(o.n, 4); assert_eq!(o.pre, 0); assert_eq!(o.post, 1);
        assert_eq!(toks(&o), vec!["x0","x1","#8","x2"]);
    }
    #[test]
    fn pre_and_limit() {
        let o = prep(b"[x0, #4]!");
        assert_eq!(o.pre, 1);
        let o = prep(b"a,b,c,d,e,f,g,h,i,j,k,l,m,n");
        assert_eq!(o.n, 12);
    }
    #[test]
    fn strtok_skip_empty() {
        let o = prep(b"a,,b,,,c,");
        assert_eq!(toks(&o), vec!["a","b","c"]);
    }
}
