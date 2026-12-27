//! 阶段 3 第一步: JNI 桥的 JSON 文本构建层走 Rust。
//!
//! `jni/ukernel_jni.c` 的 `jbuf` 增长/追加、JSON 字符串转义、字段输出
//! (`jb_need`/`jb_put`/`jb_json`/`jb_str`/`jb_cstr`/`jb_bool`/`jb_num`/
//! `jb_err_body`) 搬进 Rust, 用 `Vec`-式长度检查与 `format!` 消掉 C 侧的
//! 手工 realloc 与 switch 转义分支。
//!
//! 所有权边界: `UkRsJbuf` 与 C 的 `jbuf` 逐字段同布局, `p` 始终由 C 侧
//! 的 malloc/realloc/free 家族拥有 (Rust 通过 extern "C" 调用同一分配器),
//! 因此 `jb_return` 里的 `free(b->p)` 与 `jni_capture_begin` 的
//! `free(g_out.p)` 语义不变, 不跨 FFI 传 Rust `Vec`/`String` 所有权。
//!
//! 变参 `jb_fmt` (vsnprintf 到 t[512]) 保留在 C: 变参跨 FFI 无法安全表达,
//! 且它只是把格式化结果交给 `uk_rs_jb_put`, 不构成独立决策层。
//!
//! 三份无共享实现:
//!   - C:      `jb_*_c` 纯 C 裁判
//!   - Rust:   `uk_rs_jb_*`
//!   - Python: `tools/rust_jni_json_diff.py` 独立 jbuf/转义/字段模型

use std::ffi::{c_char, c_int, c_void, CStr};
use std::panic::catch_unwind;

extern "C" {
    fn realloc(p: *mut c_void, size: usize) -> *mut c_void;
    fn free(p: *mut c_void);
}

/// 与 C `typedef struct { char *p; size_t n, cap; } jbuf` 逐字段同布局。
#[repr(C)]
#[derive(Debug)]
pub struct UkRsJbuf {
    pub p: *mut c_char,
    pub n: usize,
    pub cap: usize,
}

pub(crate) unsafe fn need(b: &mut UkRsJbuf, extra: usize) {
    if b.n + extra + 1 <= b.cap { return; }
    let mut c = if b.cap != 0 { b.cap } else { 256 };
    while c < b.n + extra + 1 { c = c.saturating_mul(2); }
    let q = unsafe { realloc(b.p as *mut c_void, c) } as *mut c_char;
    if q.is_null() { return; }          // OOM: 保留旧缓冲, 最坏截断输出
    b.p = q; b.cap = c;
}

pub(crate) unsafe fn put(b: &mut UkRsJbuf, s: *const c_char, n: usize) {
    if s.is_null() { return; }
    unsafe { need(b, n); }
    if b.p.is_null() || b.n + n + 1 > b.cap { return; }
    unsafe {
        std::ptr::copy_nonoverlapping(s as *const u8, b.p.add(b.n) as *mut u8, n);
        b.n += n;
        *b.p.add(b.n) = 0;
    }
}

pub(crate) fn puts(b: &mut UkRsJbuf, s: &[u8]) {
    // 复用 put 的语义 (含 need/截断/NUL 收尾), 但以 Rust 切片为输入
    if s.is_empty() {
        unsafe { need(b, 0); }
        if !b.p.is_null() && b.n + 1 <= b.cap { unsafe { *b.p.add(b.n) = 0; } }
        return;
    }
    unsafe { put(b, s.as_ptr() as *const c_char, s.len()); }
}

/// C `vsnprintf(t,512,"%s",...)` 的固定缓冲语义, 用于数值/引号片段。
fn fmt(b: &mut UkRsJbuf, s: String) {
    let mut z = s.into_bytes();
    z.truncate(511);                     // snprintf 写满 512 含结尾 NUL
    puts(b, &z);
}
/// 字节版: key 可能是任意非 UTF-8 字节 (C 的 %s 不校验编码), 不能用 to_str。
pub(crate) fn fmt_bytes(b: &mut UkRsJbuf, s: &[u8]) {
    let mut z = s.to_vec();
    z.truncate(511);
    puts(b, &z);
}
pub(crate) fn key_bytes(key: *const c_char) -> &'static [u8] {
    if key.is_null() { b"" } else {
        // 只读取到 NUL 的字节切片, 生命周期绑定调用方传入的 C 指针
        unsafe { std::slice::from_raw_parts(
            key as *const u8, CStr::from_ptr(key).to_bytes().len()) }
    }
}

/// JSON 字符串内容转义 (不含两端引号): 控制字符 `\u00xx`, 换行等简写。
fn json(b: &mut UkRsJbuf, s: *const c_char, n: usize) {
    if s.is_null() { return; }
    let src = unsafe { std::slice::from_raw_parts(s as *const u8, n) };
    for &c in src {
        match c {
            b'"' => puts(b, b"\\\""),
            b'\\' => puts(b, b"\\\\"),
            b'\n' => puts(b, b"\\n"),
            b'\r' => puts(b, b"\\r"),
            b'\t' => puts(b, b"\\t"),
            0..=0x1f => fmt(b, format!("\\u{:04x}", c)),
            _ => puts(b, &[c]),
        }
    }
}

pub(crate) fn field_str(b: &mut UkRsJbuf, key: *const c_char, s: *const c_char, n: usize, comma: c_int) {
    let mut pre = b"\"".to_vec(); pre.extend_from_slice(key_bytes(key)); pre.extend_from_slice(b"\":\"");
    fmt_bytes(b, &pre);
    json(b, s, n);
    puts(b, if comma != 0 { b"\"," } else { b"\"" });
}

pub(crate) fn field_cstr(b: &mut UkRsJbuf, key: *const c_char, s: *const c_char, comma: c_int) {
    let n = if s.is_null() { 0 } else { unsafe { CStr::from_ptr(s) }.to_bytes().len() };
    field_str(b, key, s, n, comma);
}

pub(crate) fn field_bool(b: &mut UkRsJbuf, key: *const c_char, v: c_int, comma: c_int) {
    let mut z = b"\"".to_vec(); z.extend_from_slice(key_bytes(key));
    z.extend_from_slice(if v != 0 { b"\":true" } else { b"\":false" });
    if comma != 0 { z.push(b','); }
    fmt_bytes(b, &z);
}

pub(crate) fn field_num(b: &mut UkRsJbuf, key: *const c_char, v: u64, comma: c_int) {
    let mut z = b"\"".to_vec(); z.extend_from_slice(key_bytes(key));
    z.extend_from_slice(format!("\":{}", v).as_bytes());
    if comma != 0 { z.push(b','); }
    fmt_bytes(b, &z);
}

pub(crate) fn err_body(b: &mut UkRsJbuf, msg: *const c_char) {
    puts(b, b"{");
    field_bool(b, c"ok".as_ptr(), 0, 1);
    field_cstr(b, c"err".as_ptr(), msg, 0);
    puts(b, b"}");
}

// ---------------- C ABI ----------------
/// # Safety: b 指向单个 UkRsJbuf; extra 为需要追加的字节数。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_jb_need(b: *mut UkRsJbuf, extra: usize) -> c_int {
    catch_unwind(|| {
        if b.is_null() { return -99; }
        unsafe { need(&mut *b, extra); }
        0
    }).unwrap_or(-99)
}

/// # Safety: b 指向单个 UkRsJbuf; s 指向至少 n 字节 (或为 NULL)。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_jb_put(b: *mut UkRsJbuf, s: *const c_char, n: usize) -> c_int {
    catch_unwind(|| {
        if b.is_null() { return -99; }
        unsafe { put(&mut *b, s, n); }
        0
    }).unwrap_or(-99)
}

/// # Safety: b 指向单个 UkRsJbuf; s 为 NUL 结尾 C 字符串 (或 NULL)。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_jb_puts(b: *mut UkRsJbuf, s: *const c_char) -> c_int {
    catch_unwind(|| {
        if b.is_null() { return -99; }
        if s.is_null() { return 0; }
        let z = unsafe { CStr::from_ptr(s) }.to_bytes();
        puts(unsafe { &mut *b }, z);
        0
    }).unwrap_or(-99)
}

/// # Safety: b 指向单个 UkRsJbuf; s 指向至少 n 字节 (或为 NULL)。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_jb_json(b: *mut UkRsJbuf, s: *const c_char, n: usize) -> c_int {
    catch_unwind(|| {
        if b.is_null() { return -99; }
        json(unsafe { &mut *b }, s, n);
        0
    }).unwrap_or(-99)
}

/// # Safety: b/key/s 均为合法指针, s 指向至少 n 字节 (s 可为 NULL)。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_jb_str(
    b: *mut UkRsJbuf, key: *const c_char, s: *const c_char, n: usize, comma: c_int,
) -> c_int {
    catch_unwind(|| {
        if b.is_null() { return -99; }
        field_str(unsafe { &mut *b }, key, s, n, comma);
        0
    }).unwrap_or(-99)
}

/// # Safety: b/key/s 均为合法指针 (s 可为 NULL)。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_jb_cstr(
    b: *mut UkRsJbuf, key: *const c_char, s: *const c_char, comma: c_int,
) -> c_int {
    catch_unwind(|| {
        if b.is_null() { return -99; }
        field_cstr(unsafe { &mut *b }, key, s, comma);
        0
    }).unwrap_or(-99)
}

/// # Safety: b/key 为合法指针。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_jb_bool(
    b: *mut UkRsJbuf, key: *const c_char, v: c_int, comma: c_int,
) -> c_int {
    catch_unwind(|| {
        if b.is_null() { return -99; }
        field_bool(unsafe { &mut *b }, key, v, comma);
        0
    }).unwrap_or(-99)
}

/// # Safety: b/key 为合法指针。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_jb_num(
    b: *mut UkRsJbuf, key: *const c_char, v: u64, comma: c_int,
) -> c_int {
    catch_unwind(|| {
        if b.is_null() { return -99; }
        field_num(unsafe { &mut *b }, key, v, comma);
        0
    }).unwrap_or(-99)
}

/// # Safety: b 指向单个 UkRsJbuf; msg 为 NUL 结尾 C 字符串 (或 NULL)。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_jb_err_body(b: *mut UkRsJbuf, msg: *const c_char) -> c_int {
    catch_unwind(|| {
        if b.is_null() { return -99; }
        err_body(unsafe { &mut *b }, msg);
        0
    }).unwrap_or(-99)
}

/// 释放 p 并把三个字段清零 (复刻 C 的 free+memset), 供输出捕获层复用。
pub(crate) unsafe fn free_buf(b: &mut UkRsJbuf) {
    if !b.p.is_null() { unsafe { free(b.p as *mut c_void); } }
    b.p = std::ptr::null_mut(); b.n = 0; b.cap = 0;
}

/// # Safety: b 指向单个 UkRsJbuf; 释放 p 并把三个字段清零 (复刻 C 的 free+memset)。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_jb_free(b: *mut UkRsJbuf) -> c_int {
    catch_unwind(|| {
        if b.is_null() { return -99; }
        unsafe { free_buf(&mut *b); }
        0
    }).unwrap_or(-99)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fresh() -> UkRsJbuf { UkRsJbuf { p: std::ptr::null_mut(), n: 0, cap: 0 } }
    #[test]
    fn grow() {
        let mut b = fresh();
        puts(&mut b, b"hello");
        assert_eq!(b.n, 5); assert_eq!(b.cap, 256);
        assert_eq!(unsafe { CStr::from_ptr(b.p) }.to_bytes(), b"hello");
        unsafe { free(b.p as *mut c_void) };
    }
    #[test]
    fn escape() {
        let mut b = fresh();
        json(&mut b, b"a\"\n\x01\\".as_ptr() as *const c_char, 5);
        assert_eq!(unsafe { CStr::from_ptr(b.p) }.to_bytes(), b"a\\\"\\n\\u0001\\\\");
        unsafe { free(b.p as *mut c_void) };
    }
    #[test]
    fn fields() {
        let mut b = fresh();
        field_bool(&mut b, c"ok".as_ptr(), 1, 1);
        field_num(&mut b, c"count".as_ptr(), 12, 1);
        field_cstr(&mut b, c"err".as_ptr(), std::ptr::null(), 0);
        assert_eq!(unsafe { CStr::from_ptr(b.p) }.to_bytes(), b"\"ok\":true,\"count\":12,\"err\":\"\"");
        unsafe { free(b.p as *mut c_void) };
    }
}
