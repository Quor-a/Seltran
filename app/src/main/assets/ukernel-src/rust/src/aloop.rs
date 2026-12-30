//! 阶段 2 第十步: AArch64 汇编器「两遍汇编主循环控制」搬进 Rust。
//!
//! `src/uk_arm64_asm.c` 的 `uk_arm64_assemble` 原为 35 行 C 循环:
//! pass=1..2、按 '\\n' 逐行切分并 `snprintf(tmp,2048)` 截断、pass1 末
//! 累计 image_size、pass2 分配 out 缓冲、失败时格式化 `pass%d: %.235s`。
//! 本模块把**循环骨架 + 行切分 + 错误文本**搬进 Rust; 每行仍通过 C 回调
//! `asm_line` 执行 (40 余个 SIMD/FP 前置组在 C), 分配与符号表查询由 C
//! 回调完成, 不跨 FFI 共享 `as_t` 所有权。
//!
//! 三份无共享实现:
//!   - C:      `uk_arm64_assemble_c` 逐行复刻的原循环 (诊断裁判)
//!   - Rust:   `uk_rs_asm_loop` 驱动
//!   - Python: `tools/rust_loop_diff.py` 独立的两遍/行切分/错误文本模型

use std::ffi::{c_char, c_int, c_void, CStr};
use std::panic::catch_unwind;

/// C 侧提供的回调与状态读指针。
#[repr(C)]
#[derive(Clone, Copy)]
pub struct UkRsAsmLoopCfg {
    pub ctx: *mut c_void,
    pub pass_cb: Option<extern "C" fn(*mut c_void, c_int, u32)>,
    pub line_cb: Option<extern "C" fn(*mut c_void, *const c_char) -> c_int>,
    pub pos: *const u32,
    pub err: *const c_char,
    pub err_cap: usize,
    // decode phase73: 布局松弛 (尺寸伪指令向前表达式)。
    // need_relax/layout_converged 指向 C 侧 as_t 字段, 可为
    // null (旧调用方单轮 pass1)。pass_cb(3, image_size) 为
    // 收敛判定回调, layout_converged: 1 收敛/0 继续/-1 错误。
    pub need_relax: *const c_int,
    pub layout_converged: *const c_int,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct UkRsAsmLoopOut {
    pub rc: c_int,          // 0=成功 -1=某行失败 -99=参数/回调错误
    pub size: u32,          // 最终 A.pos
    pub err: [c_char; 256], // 已格式化的 "passN: ..."
}

/// 对齐 C 的 `strchr(cur,'\n')` + `snprintf(tmp,2048,"%s",cur)`:
/// 返回本行字节 (截断到 2047) 与下一段起点。
fn next_line(text: &[u8], cur: &mut usize) -> Option<Vec<u8>> {
    if *cur >= text.len() { return None; }
    let start = *cur;
    let nl = text[start..].iter().position(|&c| c == b'\n');
    let end = match nl { Some(k) => start + k, None => text.len() };
    *cur = match nl { Some(_) => end + 1, None => text.len() };
    let mut line = text[start..end].to_vec();
    line.truncate(2047);              // snprintf 2048 含 NUL
    // C 的 snprintf 遇内嵌 NUL 会截断; 这里同样处理
    if let Some(z) = line.iter().position(|&c| c == 0) { line.truncate(z); }
    Some(line)
}

/// 读 C 侧 A.err (最多 err_cap), 失败时按 C 的 "?":
fn read_c_err(cfg: &UkRsAsmLoopCfg) -> Vec<u8> {
    if cfg.err.is_null() || cfg.err_cap == 0 { return Vec::new(); }
    let mut v = Vec::with_capacity(cfg.err_cap.min(256));
    unsafe {
        for i in 0..cfg.err_cap.min(256) {
            let c = *cfg.err.add(i) as u8;
            if c == 0 { break; }
            v.push(c);
        }
    }
    v
}

/// C ABI: 驱动两遍汇编主循环。
/// # Safety
/// text 为 NUL 结尾 C 字符串; cfg 的回调/指针在调用期间必须有效;
/// out 指向单个 UkRsAsmLoopOut。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_asm_loop(
    text: *const c_char, cfg: *const UkRsAsmLoopCfg, out: *mut UkRsAsmLoopOut,
) -> c_int {
    catch_unwind(|| {
        if text.is_null() || cfg.is_null() || out.is_null() { return -99; }
        let c = unsafe { &*cfg };
        if c.pass_cb.is_none() || c.line_cb.is_none() || c.pos.is_null() { return -99; }
        let t = unsafe { CStr::from_ptr(text).to_bytes() };
        let mut o: UkRsAsmLoopOut = unsafe { std::mem::zeroed() };
        let mut image_size: u32 = 0;
        // decode phase73: pass1 布局松弛迭代至收敛 (上限同 C
        // UK_LAYOUT_MAX_ITER=64, 不收敛由 C 回调置错误)
        for pass in 1..=2i32 {
            let mut iter = 0i32;
            loop {
                (c.pass_cb.unwrap())(c.ctx, pass, image_size);
                let mut cur = 0usize;
                let mut failed = false;
                while let Some(mut line) = next_line(t, &mut cur) {
                    line.push(0);
                    let r = (c.line_cb.unwrap())(c.ctx, line.as_ptr() as *const c_char);
                    if r != 0 { failed = true; break; }
                }
                if failed {
                    o.rc = -1;
                    let e = read_c_err(c);
                    // C: snprintf(img->err, 256, "pass%d: %.235s", pass, err[0]?err:"?")
                    let body: Vec<u8> = if e.is_empty() { b"?".to_vec() } else { e };
                    let mut msg = format!("pass{}: ", pass).into_bytes();
                    let mut b = body; b.truncate(235);
                    msg.extend_from_slice(&b);
                    msg.truncate(255);
                    for (i, x) in msg.iter().enumerate() { o.err[i] = *x as c_char; }
                    unsafe { *out = o; }
                    return 0;
                }
                image_size = unsafe { *c.pos };
                if pass == 2 { break; }
                let relax = !c.need_relax.is_null()
                    && unsafe { *c.need_relax } != 0;
                if !relax { break; }
                (c.pass_cb.unwrap())(c.ctx, 3, image_size);
                let conv = if c.layout_converged.is_null() { 1 }
                           else { unsafe { *c.layout_converged } };
                if conv == 1 { break; }
                if conv < 0 || iter >= 64 {
                    o.rc = -1;
                    let e = read_c_err(c);
                    let body: Vec<u8> = if e.is_empty() {
                        b"layout does not converge".to_vec()
                    } else { e };
                    let mut msg = b"pass1: ".to_vec();
                    let mut b = body; b.truncate(235);
                    msg.extend_from_slice(&b);
                    msg.truncate(255);
                    for (i, x) in msg.iter().enumerate() { o.err[i] = *x as c_char; }
                    unsafe { *out = o; }
                    return 0;
                }
                iter += 1;
            }
        }
        o.rc = 0;
        o.size = unsafe { *c.pos };
        unsafe { *out = o; }
        0
    }).unwrap_or(-99)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn line_split() {
        let t = b"a\nb\n"; let mut c = 0;
        assert_eq!(next_line(t, &mut c), Some(b"a".to_vec()));
        assert_eq!(next_line(t, &mut c), Some(b"b".to_vec()));
        assert_eq!(next_line(t, &mut c), None);
    }
    #[test]
    fn no_trailing_newline() {
        let t = b"x"; let mut c = 0;
        assert_eq!(next_line(t, &mut c), Some(b"x".to_vec()));
        assert_eq!(next_line(t, &mut c), None);
    }
    #[test]
    fn truncation() {
        let t = vec![b'z'; 3000]; let mut c = 0;
        assert_eq!(next_line(&t, &mut c).unwrap().len(), 2047);
    }
    #[test]
    fn empty_lines_kept() {
        let t = b"\n\na\n"; let mut c = 0;
        assert_eq!(next_line(t, &mut c), Some(vec![]));
        assert_eq!(next_line(t, &mut c), Some(vec![]));
        assert_eq!(next_line(t, &mut c), Some(b"a".to_vec()));
    }
}
