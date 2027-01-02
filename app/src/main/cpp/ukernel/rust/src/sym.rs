//! 阶段 2 第六步: AArch64 汇编器「符号表管理」搬进 Rust。
//!
//! `src/uk_arm64_asm.c` 的 `sym_add` / `sym_find` 两个纯查表/登记函数。
//! FIX57: C 面 FIX55 已动态化长符号名并按 strlen+1 传 name_cap,
//! Rust 不再自加 80 截断 (此前超长名存 79 字节、完整名查不中/别名)。
//!
//! 设计为纯计算: 显式传入符号名快照数组, Rust 返回动作码/索引/截断名/
//! 错误文本, 由 C 包装应用到 `as_t` (写 sym[nsym]、nsym++、aerr);
//! `sym_find` 的 C 包装仍返回 `&A->sym[idx]` 维持调用约定。
//!
//! 独立裁判: `tools/rust_sym_diff.py` 用 C 版 `sym_add_c`/`sym_find_c`、
//! Rust FFI 与独立 Python 符号表模型三份无共享实现逐条对拍。

use std::ffi::{c_char, c_int, CStr};
use std::panic::catch_unwind;

/// 返回: 1=新增 (out_name 已填截断名), 0=已存在且 pass!=1 (无操作),
/// -1=重复定义 (pass==1), -99=参数错误。decode phase153: 符号表
/// 堆动态扩容, 无 512 上限 (旧 -2 溢出面撤销)。
///
/// # Safety
/// name 为 NUL 结尾 C 字符串; sym_names 指向 nsym 个 NUL 结尾字符串指针
/// (即已截断存储名); out_name 指向 name_cap 字节; err 指向 err_cap 字节。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_sym_add(
    name: *const c_char, _addr: u32, _is_const: c_int, _val: u64,
    sym_names: *const *const c_char, nsym: usize, pass: c_int,
    out_name: *mut c_char, name_cap: usize,
    err: *mut c_char, err_cap: usize,
) -> c_int {
    catch_unwind(|| {
        if name.is_null() || out_name.is_null() || name_cap == 0 { return -99; } // phase153
        let full = match CStr::from_ptr(name).to_bytes() { x => x };
        let names: Vec<&[u8]> = if nsym > 0 && !sym_names.is_null() {
            let ns = unsafe { std::slice::from_raw_parts(sym_names, nsym) };
            ns.iter().map(|&p| if p.is_null() { &[][..] } else { unsafe { CStr::from_ptr(p).to_bytes() } }).collect()
        } else { Vec::new() };
        // strcmp(已截断存储名, 完整输入名)
        if names.iter().any(|n| *n == full) {
            return if pass == 1 { -1 } else { 0 };
        }
        // FIX57: 全长拷贝 (name_cap 由 C 按 strlen+1 给足)
        let k = full.len().min(name_cap - 1);
        unsafe {
            std::ptr::copy_nonoverlapping(full.as_ptr(), out_name as *mut u8, k);
            *out_name.add(k) = 0;
        }
        1
    }).unwrap_or(-99)
}

/// 返回匹配索引 (0..nsym-1) 或 -1。
///
/// # Safety
/// name/sym_names 为 NUL 结尾 C 字符串 (后者 nsym 个指针)。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_sym_find(
    name: *const c_char, sym_names: *const *const c_char, nsym: usize,
) -> c_int {
    catch_unwind(|| {
        if name.is_null() { return -99; } // phase153 无符号数上限
        let full = unsafe { CStr::from_ptr(name).to_bytes() };
        if nsym == 0 || sym_names.is_null() { return -1; }
        let ns = unsafe { std::slice::from_raw_parts(sym_names, nsym) };
        for (i, &p) in ns.iter().enumerate() {
            if p.is_null() { continue; }
            if unsafe { CStr::from_ptr(p).to_bytes() } == full { return i as c_int; }
        }
        -1
    }).unwrap_or(-99)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn add_and_find() {
        let n = b"foo\0"; let mut out = [0 as c_char; 80]; let mut err = [0 as c_char; 64];
        let r = unsafe { uk_rs_sym_add(n.as_ptr() as *const c_char, 0x40, 0, 0,
                                       std::ptr::null(), 0, 1,
                                       out.as_mut_ptr(), 80, err.as_mut_ptr(), 64) };
        assert_eq!(r, 1);
        assert_eq!(unsafe { CStr::from_ptr(out.as_ptr()).to_bytes() }, b"foo");
        assert_eq!(unsafe { uk_rs_sym_find(n.as_ptr() as *const c_char,
                                           std::ptr::null(), 0) }, -1);
    }
    #[test]
    fn long_name_fix57() {
        // FIX57: 300 字符名全长存储/查找/重复登记同 C 动态面
        let long = vec![b'x'; 300];
        let mut c = long.clone(); c.push(0);
        let mut out = vec![0 as c_char; 301]; let mut err = [0 as c_char; 64];
        let r = unsafe { uk_rs_sym_add(c.as_ptr() as *const c_char, 0, 1, 7,
                                       std::ptr::null(), 0, 1,
                                       out.as_mut_ptr(), 301, err.as_mut_ptr(), 64) };
        assert_eq!(r, 1);
        assert_eq!(unsafe { CStr::from_ptr(out.as_ptr()).to_bytes() }.len(), 300);
        let stored = out.as_ptr() as *const c_char;
        let arr = [stored];
        assert_eq!(unsafe { uk_rs_sym_find(c.as_ptr() as *const c_char,
                                           arr.as_ptr(), 1) }, 0);
        // pass1 重登记同名 = 重复定义 -1 (不新增别名符号)
        assert_eq!(unsafe { uk_rs_sym_add(c.as_ptr() as *const c_char, 0, 1, 7,
                                       arr.as_ptr(), 1, 1,
                                       out.as_mut_ptr(), 301, err.as_mut_ptr(), 64) }, -1);
    }
    #[test]
    fn no_symbol_cap_phase153() {
        // phase153: 512 以上符号数不再溢出拒绝
        let mut out = [0 as c_char; 80]; let mut err = [0 as c_char; 64];
        let r = unsafe { uk_rs_sym_add(b"z\0".as_ptr() as *const c_char, 0, 0, 0,
                                       std::ptr::null(), 512, 2,
                                       out.as_mut_ptr(), 80, err.as_mut_ptr(), 64) };
        assert_eq!(r, 1);
        assert_eq!(unsafe { CStr::from_ptr(out.as_ptr()).to_bytes() }, b"z");
    }
}
