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

/// 与 C `UK_JB_MAX` 一致的单缓冲硬上限; 失败哨兵 `cap == usize::MAX`
/// 与 C `JB_FAILED` 一致 (布局不变, 不新增字段)。
pub(crate) const UK_JB_MAX: usize = 16 * 1024 * 1024;
pub(crate) fn failed(b: &UkRsJbuf) -> bool { b.cap == usize::MAX }
/// FFI handle 基本校验: 对齐由入口查; 这里查 n/cap/p 自洽性。
/// 哨兵状态 (cap=MAX) 视为合法的已失败状态, 后续追加 no-op。
pub(crate) fn valid(b: &UkRsJbuf) -> bool {
    if failed(b) { return b.n <= UK_JB_MAX; }
    b.n <= b.cap && b.cap <= UK_JB_MAX + 1 && (b.cap == 0) == b.p.is_null()
}

pub(crate) unsafe fn need(b: &mut UkRsJbuf, extra: usize) {
    if failed(b) { return; }
    if b.n > UK_JB_MAX || extra > UK_JB_MAX - b.n {
        b.cap = usize::MAX; return;
    }
    let want = b.n + extra + 1;          // 已证不溢出
    if want <= b.cap { return; }
    let mut c = if b.cap != 0 { b.cap } else { 256 };
    while c < want {
        if c > (UK_JB_MAX + 1) / 2 { c = want; break; }
        c *= 2;
    }
    let q = unsafe { realloc(b.p as *mut c_void, c) } as *mut c_char;
    if q.is_null() { b.cap = usize::MAX; return; }  // OOM 标记失败, 不静默截断
    b.p = q; b.cap = c;
}

pub(crate) unsafe fn put(b: &mut UkRsJbuf, s: *const c_char, n: usize) {
    if s.is_null() || failed(b) { return; }
    unsafe { need(b, n); }
    if failed(b) || b.p.is_null() || n > b.cap - b.n - 1 { return; }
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
        if !failed(b) && !b.p.is_null() && b.n + 1 <= b.cap {
            unsafe { *b.p.add(b.n) = 0; }
        }
        return;
    }
    unsafe { put(b, s.as_ptr() as *const c_char, s.len()); }
}

/// 数值/引号片段全量写入 (与 C jb_vfmt 一致, 不再 511 字节静默截断)。
fn fmt(b: &mut UkRsJbuf, s: String) {
    puts(b, s.as_bytes());
}
/// 字节版: key 可能是任意非 UTF-8 字节 (C 的 %s 不校验编码), 不能用 to_str。
pub(crate) fn fmt_bytes(b: &mut UkRsJbuf, s: &[u8]) {
    puts(b, s);
}
/// # Safety: key 为 NULL 或指向 NUL 结尾 C 字符串, 且在返回切片使用期间存活。
pub(crate) unsafe fn key_bytes<'a>(key: *const c_char) -> &'a [u8] {
    if key.is_null() { b"" } else {
        // 只读取到 NUL 的字节切片, 生命周期绑定调用方传入的 C 指针
        unsafe { std::slice::from_raw_parts(
            key as *const u8, CStr::from_ptr(key).to_bytes().len()) }
    }
}

/// JSON 字符串内容转义 (不含两端引号), 与 C `jb_json_c` 逐字节一致:
/// 控制字符 `\u00xx`; 合法 2/3 字节 UTF-8 原样保留; 合法 4 字节改写为
/// JSON 代理对 (modified UTF-8 不接受标准 4 字节形式); 非法/截断/
/// overlong/代理码点字节逐个替换为 `\ufffd`, 保证 NewStringUTF 安全。
fn json(b: &mut UkRsJbuf, s: *const c_char, n: usize) {
    if s.is_null() { return; }
    let src = unsafe { std::slice::from_raw_parts(s as *const u8, n) };
    let mut i = 0;
    while i < src.len() {
        let c = src[i];
        if c < 0x80 {
            match c {
                b'"' => puts(b, b"\\\""),
                b'\\' => puts(b, b"\\\\"),
                b'\n' => puts(b, b"\\n"),
                b'\r' => puts(b, b"\\r"),
                b'\t' => puts(b, b"\\t"),
                0..=0x1f => fmt(b, format!("\\u{:04x}", c)),
                _ => puts(b, &[c]),
            }
            i += 1;
            continue;
        }
        let (len, mut cp, lo, hi): (usize, u32, u8, u8) = match c {
            0xc2..=0xdf => (2, (c & 0x1f) as u32, 0x80, 0xbf),
            0xe0 => (3, (c & 0x0f) as u32, 0xa0, 0xbf),
            0xed => (3, (c & 0x0f) as u32, 0x80, 0x9f),
            0xe1..=0xec | 0xee..=0xef => (3, (c & 0x0f) as u32, 0x80, 0xbf),
            0xf0 => (4, (c & 0x07) as u32, 0x90, 0xbf),
            0xf4 => (4, (c & 0x07) as u32, 0x80, 0x8f),
            0xf1..=0xf3 => (4, (c & 0x07) as u32, 0x80, 0xbf),
            _ => (0, 0, 0, 0),
        };
        if len == 0 || i + len > src.len()
            || src[i + 1] < lo || src[i + 1] > hi
            || (len > 2 && src[i + 2] & 0xc0 != 0x80)
            || (len > 3 && src[i + 3] & 0xc0 != 0x80)
        {
            puts(b, b"\\ufffd");
            i += 1;
            continue;
        }
        cp = (cp << 6) | (src[i + 1] & 0x3f) as u32;
        if len > 2 { cp = (cp << 6) | (src[i + 2] & 0x3f) as u32; }
        if len > 3 { cp = (cp << 6) | (src[i + 3] & 0x3f) as u32; }
        if len == 4 {
            let v = cp - 0x10000;
            fmt(b, format!("\\u{:04x}\\u{:04x}",
                           0xd800 + (v >> 10), 0xdc00 + (v & 0x3ff)));
        } else {
            puts(b, &src[i..i + len]);
        }
        i += len;
    }
}

pub(crate) fn field_str(b: &mut UkRsJbuf, key: *const c_char, s: *const c_char, n: usize, comma: c_int) {
    let mut pre = b"\"".to_vec(); pre.extend_from_slice(unsafe { key_bytes(key) }); pre.extend_from_slice(b"\":\"");
    fmt_bytes(b, &pre);
    json(b, s, n);
    puts(b, if comma != 0 { b"\"," } else { b"\"" });
}

pub(crate) fn field_cstr(b: &mut UkRsJbuf, key: *const c_char, s: *const c_char, comma: c_int) {
    let n = if s.is_null() { 0 } else { unsafe { CStr::from_ptr(s) }.to_bytes().len() };
    field_str(b, key, s, n, comma);
}

pub(crate) fn field_bool(b: &mut UkRsJbuf, key: *const c_char, v: c_int, comma: c_int) {
    let mut z = b"\"".to_vec(); z.extend_from_slice(unsafe { key_bytes(key) });
    z.extend_from_slice(if v != 0 { b"\":true" } else { b"\":false" });
    if comma != 0 { z.push(b','); }
    fmt_bytes(b, &z);
}

pub(crate) fn field_num(b: &mut UkRsJbuf, key: *const c_char, v: u64, comma: c_int) {
    let mut z = b"\"".to_vec(); z.extend_from_slice(unsafe { key_bytes(key) });
    z.extend_from_slice(format!("\":{}", v).as_bytes());
    if comma != 0 { z.push(b','); }
    fmt_bytes(b, &z);
}

pub(crate) fn field_num_signed(b: &mut UkRsJbuf, key: *const c_char, v: i64, comma: c_int) {
    let mut z = b"\"".to_vec(); z.extend_from_slice(unsafe { key_bytes(key) });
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
/// handle 校验: 非空、对齐、字段自洽 (见 valid)。传错/已释放后字段被清零的
/// handle 会在这里被拒 (-99), 而不是解引用任意指针继续写。
pub(crate) fn check(b: *mut UkRsJbuf) -> bool {
    !b.is_null()
        && (b as usize) % std::mem::align_of::<UkRsJbuf>() == 0
        && valid(unsafe { &*b })
}

/// # Safety: b 指向单个 UkRsJbuf; extra 为需要追加的字节数。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_jb_need(b: *mut UkRsJbuf, extra: usize) -> c_int {
    catch_unwind(|| {
        if !check(b) { return -99; }
        unsafe { need(&mut *b, extra); }
        0
    }).unwrap_or(-99)
}

/// # Safety: b 指向单个 UkRsJbuf; s 指向至少 n 字节 (或为 NULL)。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_jb_put(b: *mut UkRsJbuf, s: *const c_char, n: usize) -> c_int {
    catch_unwind(|| {
        if !check(b) { return -99; }
        unsafe { put(&mut *b, s, n); }
        0
    }).unwrap_or(-99)
}

/// # Safety: b 指向单个 UkRsJbuf; s 为 NUL 结尾 C 字符串 (或 NULL)。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_jb_puts(b: *mut UkRsJbuf, s: *const c_char) -> c_int {
    catch_unwind(|| {
        if !check(b) { return -99; }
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
        if !check(b) { return -99; }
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
        if !check(b) { return -99; }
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
        if !check(b) { return -99; }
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
        if !check(b) { return -99; }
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
        if !check(b) { return -99; }
        field_num(unsafe { &mut *b }, key, v, comma);
        0
    }).unwrap_or(-99)
}

/// # Safety: b 指向单个 UkRsJbuf; msg 为 NUL 结尾 C 字符串 (或 NULL)。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_jb_err_body(b: *mut UkRsJbuf, msg: *const c_char) -> c_int {
    catch_unwind(|| {
        if !check(b) { return -99; }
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
        if !check(b) { return -99; }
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
    fn need_overflow_marks_failed() {
        let mut b = fresh();
        unsafe { need(&mut b, usize::MAX); }
        assert!(failed(&b));
        puts(&mut b, b"x");
        assert_eq!(b.n, 0);
        unsafe { free_buf(&mut b); }
        let mut b = fresh();
        unsafe { need(&mut b, UK_JB_MAX + 1); }
        assert!(failed(&b));
        unsafe { free_buf(&mut b); }
    }
    #[test]
    fn json_utf8_sanitized() {
        let mut b = fresh();
        let raw: &[u8] = b"a\xff\x80\xc0\x80\xe4\xbd\xa0\xf0\x9f\x98\x80\xed\xa0\x80\xe4\xbd";
        json(&mut b, raw.as_ptr() as *const c_char, raw.len());
        assert_eq!(unsafe { CStr::from_ptr(b.p) }.to_bytes(),
                   "a\\ufffd\\ufffd\\ufffd\\ufffd\u{4f60}\\ud83d\\ude00\\ufffd\\ufffd\\ufffd\\ufffd\\ufffd".as_bytes());
        unsafe { free_buf(&mut b); }
    }
    #[test]
    fn invalid_handle_rejected() {
        let mut b = UkRsJbuf { p: std::ptr::null_mut(), n: 5, cap: 0 };
        assert_eq!(unsafe { uk_rs_jb_put(&mut b, c"x".as_ptr(), 1) }, -99);
        assert_eq!(unsafe { uk_rs_jb_need(std::ptr::null_mut(), 1) }, -99);
        let mut b = fresh();
        assert_eq!(unsafe { uk_rs_jb_free(&mut b) }, 0);
        assert_eq!(unsafe { uk_rs_jb_free(&mut b) }, 0); // double free 幂等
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
