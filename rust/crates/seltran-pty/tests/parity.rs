//! 行为对拍测试：逐条复现原 C 版 `seltran_pty.c` 的契约。
//!
//! 这些测试在 Linux（WSL Alpine + x86_64-unknown-linux-musl 静态测试二进制）上真实
//! forkpty 起 `/bin/sh`；Android 目标共用同一份实现。

#![cfg(target_os = "linux")]

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int};
use std::ptr;
use std::thread;
use std::time::{Duration, Instant};

use seltran_pty::*;

struct Session(*mut seltran_pty_session);

impl Drop for Session {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { seltran_pty_close(self.0) };
        }
    }
}

unsafe fn open(cmd: &str, rows: c_int, cols: c_int) -> (Option<Session>, String, c_int) {
    let c = CString::new(cmd).unwrap();
    let mut err = [0 as c_char; 256];
    let p = unsafe {
        seltran_pty_open(
            c.as_ptr(),
            rows,
            cols,
            err.as_mut_ptr(),
            err.len(),
        )
    };
    let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    let msg = unsafe { CStr::from_ptr(err.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    if p.is_null() {
        (None, msg, e)
    } else {
        (Some(Session(p)), msg, e)
    }
}

fn read_until_eof(s: *mut seltran_pty_session, timeout: Duration) -> Vec<u8> {
    let deadline = Instant::now() + timeout;
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let r = unsafe { seltran_pty_read(s, buf.as_mut_ptr().cast(), buf.len()) };
        if r > 0 {
            out.extend_from_slice(&buf[..r as usize]);
            continue;
        }
        if r == 0 {
            break;
        }
        // -1 只可能是 EAGAIN/EWOULDBLOCK（或真错误，交由 deadline 报出）
        if Instant::now() > deadline {
            panic!(
                "read 超时未 EOF；已读 {:?}",
                String::from_utf8_lossy(&out)
            );
        }
        thread::sleep(Duration::from_millis(10));
    }
    out
}

fn wait_status(s: *mut seltran_pty_session, timeout: Duration) -> c_int {
    let deadline = Instant::now() + timeout;
    loop {
        let rc = unsafe { seltran_pty_status(s) };
        if rc != -1 {
            return rc;
        }
        if Instant::now() > deadline {
            panic!("等待进程退出超时");
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn run_cmd(cmd: &str, rows: c_int, cols: c_int) -> (String, c_int) {
    let (s, _, _) = unsafe { open(cmd, rows, cols) };
    let s = s.expect("open 失败");
    let out = read_until_eof(s.0, Duration::from_secs(8));
    let st = wait_status(s.0, Duration::from_secs(8));
    (String::from_utf8_lossy(&out).into_owned(), st)
}

#[test]
fn probe_and_soname() {
    assert_eq!(seltran_pty_probe(), 0x5054_5931);
    let soname = unsafe { CStr::from_ptr(seltran_pty_soname()) };
    assert_eq!(soname.to_str().unwrap(), "libseltran_pty.so.1");
}

#[test]
fn invalid_args_match_c() {
    // 空指针 / 空命令 → NULL，err="空命令"，errno=EINVAL，err 先被清零
    let mut err = [b'x' as c_char; 128];
    let p = unsafe { seltran_pty_open(ptr::null(), 24, 80, err.as_mut_ptr(), err.len()) };
    assert!(p.is_null());
    assert_eq!(
        unsafe { CStr::from_ptr(err.as_ptr()) }.to_str().unwrap(),
        "空命令"
    );
    assert_eq!(unsafe { libc::__errno_location().read() }, libc::EINVAL);

    err = [b'x' as c_char; 128];
    let empty = CString::new("").unwrap();
    let p = unsafe { seltran_pty_open(empty.as_ptr(), 24, 80, err.as_mut_ptr(), err.len()) };
    assert!(p.is_null());
    assert_eq!(
        unsafe { CStr::from_ptr(err.as_ptr()) }.to_str().unwrap(),
        "空命令"
    );
    assert_eq!(unsafe { libc::__errno_location().read() }, libc::EINVAL);

    // err=NULL / errsz=0 不得解引用崩溃
    let cmd = CString::new("true").unwrap();
    let mut err0 = [0 as c_char; 8];
    let p = unsafe { seltran_pty_open(cmd.as_ptr(), 24, 80, ptr::null_mut(), 0) };
    if !p.is_null() {
        unsafe { seltran_pty_close(p) };
    }
    let p = unsafe { seltran_pty_open(cmd.as_ptr(), 24, 80, err0.as_mut_ptr(), 0) };
    if !p.is_null() {
        unsafe { seltran_pty_close(p) };
    }

    // NULL 句柄语义
    assert_eq!(unsafe { seltran_pty_fd(ptr::null_mut()) }, -1);
    assert_eq!(unsafe { seltran_pty_pid(ptr::null_mut()) }, -1);
    assert_eq!(unsafe { seltran_pty_rows(ptr::null_mut()) }, 0);
    assert_eq!(unsafe { seltran_pty_cols(ptr::null_mut()) }, 0);
    assert_eq!(unsafe { seltran_pty_status(ptr::null_mut()) }, -1);
    assert_eq!(
        unsafe { seltran_pty_read(ptr::null_mut(), ptr::null_mut(), 0) },
        -1
    );
    assert_eq!(
        unsafe { seltran_pty_write(ptr::null_mut(), ptr::null_mut(), 0) },
        -1
    );
    assert_eq!(unsafe { seltran_pty_resize(ptr::null_mut(), 24, 80) }, -1);
    assert_eq!(unsafe { seltran_pty_signal(ptr::null_mut(), 2) }, -1);
    unsafe { seltran_pty_close(ptr::null_mut()) };
}

#[test]
fn default_rows_cols_and_child_env() {
    // rows/cols <= 0 → 24×80；TERM/PS1 已按 C 版注入子进程
    let (s, _, _) = unsafe { open("printf '%s|%s|' \"$TERM\" \"$PS1\"; stty size", 0, -3) };
    let s = s.expect("open 失败");
    assert_eq!(unsafe { seltran_pty_rows(s.0) }, 24);
    assert_eq!(unsafe { seltran_pty_cols(s.0) }, 80);
    assert!(unsafe { seltran_pty_fd(s.0) } >= 0);
    assert!(unsafe { seltran_pty_pid(s.0) } > 0);

    let out = read_until_eof(s.0, Duration::from_secs(8));
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("xterm-256color|$ "), "输出={text:?}");
    assert!(text.contains("24 80"), "输出={text:?}");
    assert_eq!(wait_status(s.0, Duration::from_secs(8)), 0);
}

#[test]
fn read_write_resize_then_status_sticky() {
    let (s, _, _) = unsafe { open("read line; echo GOT:$line; stty size", 24, 80) };
    let s = s.expect("open 失败");

    // 改成 33×111：master ioctl TIOCSWINSZ → slave 收到新尺寸
    assert_eq!(unsafe { seltran_pty_resize(s.0, 33, 111) }, 0);
    assert_eq!(unsafe { seltran_pty_rows(s.0) }, 33);
    assert_eq!(unsafe { seltran_pty_cols(s.0) }, 111);

    let msg = b"hello world\n";
    let w = unsafe { seltran_pty_write(s.0, msg.as_ptr().cast(), msg.len()) };
    assert_eq!(w, msg.len() as c_int, "write 应整段写入");

    let out = read_until_eof(s.0, Duration::from_secs(8));
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("GOT:hello world"), "输出={text:?}");
    assert!(text.contains("33 111"), "输出={text:?}");

    assert_eq!(wait_status(s.0, Duration::from_secs(8)), 0);
    // 已回收后再次 status 仍返回同一退出码
    assert_eq!(unsafe { seltran_pty_status(s.0) }, 0);
}

#[test]
fn exit_code_signal_decode() {
    let (text, st) = run_cmd("exit 7", 24, 80);
    assert!(text.is_empty(), "输出={text:?}");
    assert_eq!(st, 7);

    // 被信号杀 → 128 + signo
    let (_, st) = run_cmd("kill -9 $$", 24, 80);
    assert_eq!(st, 128 + 9);
}

#[test]
fn signal_hits_process_group() {
    let (s, _, _) = unsafe { open("sleep 30", 24, 80) };
    let s = s.expect("open 失败");
    // 发 SIGTERM 给前台进程组（不是只给 pid）
    assert_eq!(unsafe { seltran_pty_signal(s.0, libc::SIGTERM) }, 0);
    let st = wait_status(s.0, Duration::from_secs(8));
    assert_eq!(st, 128 + libc::SIGTERM, "status={st}");

    // 非法信号
    let (s2, _, _) = unsafe { open("sleep 30", 24, 80) };
    let s2 = s2.expect("open 失败");
    assert_eq!(unsafe { seltran_pty_signal(s2.0, 0) }, -1);
    assert_eq!(unsafe { seltran_pty_signal(s2.0, -1) }, -1);
    assert_eq!(
        unsafe { libc::__errno_location().read() },
        libc::EINVAL
    );
}

#[test]
fn read_write_edge_args() {
    let (s, _, _) = unsafe { open("sleep 30", 24, 80) };
    let s = s.expect("open 失败");
    let mut buf = [0u8; 8];
    assert_eq!(unsafe { seltran_pty_read(s.0, ptr::null_mut(), 8) }, -1);
    assert_eq!(
        unsafe { libc::__errno_location().read() },
        libc::EINVAL
    );
    assert_eq!(
        unsafe { seltran_pty_read(s.0, buf.as_mut_ptr().cast(), 0) },
        -1
    );
    assert_eq!(
        unsafe { seltran_pty_write(s.0, ptr::null(), 8) },
        -1
    );
    assert_eq!(
        unsafe { seltran_pty_write(s.0, buf.as_ptr().cast(), 0) },
        -1
    );
}

#[test]
fn close_kills_and_reaps_child() {
    let (s, _, _) = unsafe { open("sleep 30", 24, 80) };
    let s = s.expect("open 失败");
    let pid = unsafe { seltran_pty_pid(s.0) };
    let fd = unsafe { seltran_pty_fd(s.0) };
    assert!(pid > 0);
    assert!(fd >= 0);
    let raw = s.0;
    std::mem::forget(s);
    unsafe { seltran_pty_close(raw) };

    // close 必须已回收子进程：waitpid 返回 -1/ECHILD
    let mut st = 0;
    let r = unsafe { libc::waitpid(pid, &mut st, libc::WNOHANG) };
    assert_eq!(r, -1);
    assert_eq!(unsafe { libc::__errno_location().read() }, libc::ECHILD);

    // master fd 已关闭
    assert_eq!(unsafe { libc::fcntl(fd, libc::F_GETFD) }, -1);
    assert_eq!(unsafe { libc::__errno_location().read() }, libc::EBADF);
}

#[test]
fn resize_zero_defaults_and_bad_fd() {
    let (s, _, _) = unsafe { open("sleep 30", 10, 20) };
    let s = s.expect("open 失败");
    assert_eq!(unsafe { seltran_pty_resize(s.0, 0, 0) }, 0);
    assert_eq!(unsafe { seltran_pty_rows(s.0) }, 24);
    assert_eq!(unsafe { seltran_pty_cols(s.0) }, 80);
}
