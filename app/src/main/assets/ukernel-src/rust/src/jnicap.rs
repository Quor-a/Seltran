//! 阶段 3 第二步: JNI 输出捕获层走 Rust。
//!
//! 把 `jni/ukernel_jni.c` 的 `g_out` 进程级静态缓冲、`jni_sink` 的
//! `UK_JNI_OUTMAX=65536` 截断、`jni_capture_begin` 的 free+清零、
//! `jb_read_file` 的 `rewind`+`fread(t,1024)` 循环搬进 Rust。
//!
//! 复用 `jnijson.rs` 的 `UkRsJbuf`/`need`/`put`/`free_buf`, 不复制
//! jbuf 增长实现; `p` 仍由 C 分配器拥有 (extern "C" realloc/free)。
//! `uk_rs_jni_sink` 的类型就是 C `uk_set_output_sink` 要求的
//! `void (*)(void*, int, const char*, size_t)`, 可作为函数指针直接注册,
//! 内部 `catch_unwind` 保证 panic 不越过回调边界。
//!
//! 文件读取用 libc 的 `fread`/`rewind`, `FILE*` 以 opaque `*mut c_void`
//! 跨 FFI 传递 (不构造 Rust 文件对象), 与 C 的 `jb_read_file` 同语义。
//!
//! 三份无共享实现:
//!   - C:      `jni_sink_c`/`jb_read_file_c`/`jni_capture_begin_c`
//!   - Rust:   `uk_rs_jni_sink`/`uk_rs_jb_read_file`/`uk_rs_jni_capture_begin`
//!   - Python: `tools/rust_jni_capture_diff.py` 独立 64KB 截断与
//!             fread/rewind 追加模型

use std::ffi::{c_char, c_int, c_void};
use std::panic::catch_unwind;

use crate::jnijson::{check, free_buf, put, UkRsJbuf};

pub const UK_JNI_OUTMAX: usize = 65536;
/// 与 C `UK_JNI_TRACE_MAX` 一致的 trace 回读上限。
pub const UK_JNI_TRACE_MAX: usize = 256 * 1024;

/// 与 C 的 `static jbuf g_out` 对应的进程级缓冲, 以 Mutex 保护:
/// 不再是 `static mut` + `&'static mut` (并发即数据竞争/别名 UB)。
/// C 侧 native 入口另有全局锁串行 guest 执行; 本锁保证本模块每个
/// 入口自身线程安全。`uk_rs_jni_out` 返回的裸指针在下一次
/// capture_begin/sink 前有效, 调用方须在外部串行化下读取 (C 侧已满足)。
struct Gout(std::sync::Mutex<UkRsJbuf>);
// SAFETY: UkRsJbuf 内的裸指针只在 Mutex 持有期间被解引用 (out() 除外,
// 其契约见上); 指针本身跨线程传递不构成数据竞争。
unsafe impl Sync for Gout {}
static G_OUT: Gout = Gout(std::sync::Mutex::new(UkRsJbuf {
    p: std::ptr::null_mut(),
    n: 0,
    cap: 0,
}));
fn gout() -> std::sync::MutexGuard<'static, UkRsJbuf> {
    G_OUT.0.lock().unwrap_or_else(|e| e.into_inner())
}

extern "C" {
    fn fread(ptr: *mut c_void, size: usize, nmemb: usize, stream: *mut c_void) -> usize;
    fn rewind(stream: *mut c_void);
}

/// C 函数指针签名: `void (*)(void *opaque, int fd, const char *s, size_t n)`。
/// # Safety
/// s 指向至少 n 字节; 由 C 的 uk_set_output_sink 回调调用。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_jni_sink(
    opaque: *mut c_void, fd: c_int, s: *const c_char, n: usize,
) {
    let _ = catch_unwind(|| {
        let _ = (opaque, fd);
        if s.is_null() { return; }
        let mut b = gout();
        if b.n >= UK_JNI_OUTMAX { return; }
        let mut k = n;
        if k > UK_JNI_OUTMAX - b.n { k = UK_JNI_OUTMAX - b.n; }
        unsafe { put(&mut b, s, k); }
    });
}

/// 复刻 C `free(g_out.p); memset(&g_out,0,sizeof(g_out))`。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_jni_capture_begin() -> c_int {
    catch_unwind(|| {
        unsafe { free_buf(&mut gout()); }
        0
    }).unwrap_or(-99)
}

/// 供 C 的 `jni_run_tail` 读取捕获内容 (在混合下替代 `g_out.p/n/cap`)。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_jni_out() -> *const c_char {
    catch_unwind(|| gout().p as *const c_char).unwrap_or(std::ptr::null())
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_jni_out_len() -> usize {
    catch_unwind(|| gout().n).unwrap_or(0)
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_jni_out_cap() -> usize {
    catch_unwind(|| gout().cap).unwrap_or(0)
}

/// 复刻 C `jb_read_file`: rewind 后按 1024 字节块 fread 追加到 b。
/// # Safety
/// b 指向单个 UkRsJbuf; f 为合法 FILE* (可为 NULL, 此时直接返回)。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_jb_read_file(b: *mut UkRsJbuf, f: *mut c_void) -> c_int {
    catch_unwind(|| {
        if !check(b) { return -99; }
        if f.is_null() { return 0; }
        unsafe { rewind(f); }
        // trace 回读封顶: 本次最多追加 UK_JNI_TRACE_MAX 字节
        let mut left = UK_JNI_TRACE_MAX;
        let mut t = [0u8; 1024];
        while left > 0 {
            let want = left.min(t.len());
            let n = unsafe {
                fread(t.as_mut_ptr() as *mut c_void, 1, want, f)
            };
            if n == 0 { break; }
            unsafe { put(&mut *b, t.as_ptr() as *const c_char, n); }
            left -= n;
        }
        0
    }).unwrap_or(-99)
}

#[cfg(test)]
mod tests {
    use super::*;
    // G_OUT 是进程级状态: cargo test 并行跑用例时先串行化本模块用例
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    fn serial() -> std::sync::MutexGuard<'static, ()> {
        SERIAL.lock().unwrap_or_else(|e| e.into_inner())
    }
    #[test]
    fn outmax() { assert_eq!(UK_JNI_OUTMAX, 65536); }
    #[test]
    fn capture_cycle() {
        let _g = serial();
        unsafe {
            uk_rs_jni_capture_begin();
            assert_eq!(uk_rs_jni_out_len(), 0);
            assert_eq!(uk_rs_jni_out_cap(), 0);
            let s = b"hello";
            uk_rs_jni_sink(std::ptr::null_mut(), 1, s.as_ptr() as *const c_char, s.len());
            assert_eq!(uk_rs_jni_out_len(), 5);
            assert_eq!(uk_rs_jni_out_cap(), 256);
            uk_rs_jni_capture_begin();
            assert_eq!(uk_rs_jni_out_len(), 0);
            assert_eq!(uk_rs_jni_out_cap(), 0);
        }
    }
    #[test]
    fn trunc() {
        let _g = serial();
        unsafe {
            uk_rs_jni_capture_begin();
            let big = vec![b'Z'; 70000];
            uk_rs_jni_sink(std::ptr::null_mut(), 1, big.as_ptr() as *const c_char, big.len());
            assert_eq!(uk_rs_jni_out_len(), 65536);
            uk_rs_jni_sink(std::ptr::null_mut(), 1, b"x".as_ptr() as *const c_char, 1);
            assert_eq!(uk_rs_jni_out_len(), 65536);
            uk_rs_jni_capture_begin();
        }
    }
    #[test]
    fn concurrent_sink_is_safe() {
        let _g = serial();
        unsafe { uk_rs_jni_capture_begin(); }
        let hs: Vec<_> = (0..8).map(|_| std::thread::spawn(|| {
            let s = [b'y'; 1000];
            for _ in 0..10 {
                unsafe {
                    uk_rs_jni_sink(std::ptr::null_mut(), 1,
                                   s.as_ptr() as *const c_char, s.len());
                }
            }
        })).collect();
        for h in hs { h.join().unwrap(); }
        // 8*10*1000=80000, 截断到 OUTMAX, 且不崩溃/不越界
        assert_eq!(unsafe { uk_rs_jni_out_len() }, UK_JNI_OUTMAX);
        unsafe { uk_rs_jni_capture_begin(); }
    }
}
