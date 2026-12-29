//! 阶段 3 第三步: JNI 返回 JSON 的尾部字段编排走 Rust。
//!
//! 把 `jni/ukernel_jni.c` 的 `jni_run_tail` 里固定的字段序列
//! (`output` → 可选 `trace` → `steps` → `exit` → `err` → `}`) 搬进 Rust,
//! 复用 `jnijson.rs` 的 `field_str`/`field_num`/`field_cstr`/`puts`,
//! **不复制** jbuf 增长与转义实现。
//!
//! 所有权边界不变: `o` 指向 C 的 `jbuf` (与 `UkRsJbuf` 同布局),
//! `p` 仍由 C 分配器拥有; trace 文件读取、tmpfile 关闭、策略/代码释放
//! 与 JNI 字符串 Release 仍留在 C 包装里。
//!
//! 三份无共享实现:
//!   - C:      `jni_run_tail_fields_c` 纯 C 裁判
//!   - Rust:   `uk_rs_jni_run_tail`
//!   - Python: `tools/rust_jni_tail_diff.py` 独立字段编排/转义/数值模型

use std::ffi::{c_char, c_int};
use std::panic::catch_unwind;

use crate::jnijson::{check, field_cstr, field_num, field_num_signed, field_str, puts, UkRsJbuf};

/// 复刻 C `jni_run_tail` 的字段序列。
///
/// - `output`/`trace` 用**显式长度** (可含内嵌 NUL, 由 JSON 转义处理);
/// - `err` 是 NUL 结尾 C 字符串 (用 strlen 语义, 可为 NULL);
/// - `exitcode` 按有符号十进制输出 (-1 就是 -1, 与 C 裁判一致)。
///
/// # Safety
/// `o` 指向单个 `UkRsJbuf`; `output` 指向至少 `output_len` 字节,
/// `trace` (当 has_trace!=0) 指向至少 `trace_len` 字节; `err` 为合法
/// NUL 结尾字符串或 NULL。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_jni_run_tail(
    o: *mut UkRsJbuf,
    output: *const c_char,
    output_len: usize,
    trace: *const c_char,
    trace_len: usize,
    has_trace: c_int,
    steps: u64,
    exitcode: c_int,
    err: *const c_char,
) -> c_int {
    catch_unwind(|| {
        if !check(o) { return -99; }
        if (output.is_null() && output_len > 0)
            || (has_trace != 0 && trace.is_null() && trace_len > 0) {
            return -99;
        }
        let b = unsafe { &mut *o };
        field_str(b, c"output".as_ptr(), output, output_len, 1);
        if has_trace != 0 {
            field_str(b, c"trace".as_ptr(), trace, trace_len, 1);
        }
        field_num(b, c"steps".as_ptr(), steps, 1);
        field_num_signed(b, c"exit".as_ptr(), exitcode as i64, 1);
        field_cstr(b, c"err".as_ptr(), err, 0);
        puts(b, b"}");
        0
    })
    .unwrap_or(-99)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    #[test]
    fn basic() {
        let mut b = UkRsJbuf { p: std::ptr::null_mut(), n: 0, cap: 0 };
        let out = b"hi\n";
        let err = b"bad\0";
        unsafe {
            uk_rs_jni_run_tail(&mut b, out.as_ptr() as *const c_char, out.len(),
                               std::ptr::null(), 0, 0, 10, -1,
                               err.as_ptr() as *const c_char);
            let got = CStr::from_ptr(b.p).to_bytes();
            assert_eq!(got, b"\"output\":\"hi\\n\",\"steps\":10,\"exit\":-1,\"err\":\"bad\"}");
            crate::jnijson::free_buf(&mut b);
        }
    }

    #[test]
    fn with_trace() {
        let mut b = UkRsJbuf { p: std::ptr::null_mut(), n: 0, cap: 0 };
        let tr = b"0x20 add\n";
        unsafe {
            uk_rs_jni_run_tail(&mut b, std::ptr::null(), 0,
                               tr.as_ptr() as *const c_char, tr.len(), 1,
                               1, 7, std::ptr::null());
            let got = CStr::from_ptr(b.p).to_bytes();
            assert_eq!(got, b"\"output\":\"\",\"trace\":\"0x20 add\\n\",\"steps\":1,\"exit\":7,\"err\":\"\"}");
            crate::jnijson::free_buf(&mut b);
        }
    }
}
